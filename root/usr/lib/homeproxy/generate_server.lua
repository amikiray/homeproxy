#!/usr/bin/lua
-- SPDX-License-Identifier: GPL-2.0-only
-- HomeProxy server config generator (meow-rs kernel).
-- Reads /etc/config/homeproxy `server` sections and emits the meow server
-- config to /var/run/homeproxy/meow-s.yaml. The file holds JSON text,
-- which is valid YAML 1.2 for meow's serde_yaml parser (migration spec
-- 4.1/5). Only `enabled=1` + `type=shadowsocks` sections become
-- `listeners:` entries; every other enabled server section is skipped
-- with a stderr warning and recorded in unsupported-nodes.json
-- (role="server").

package.path = (os.getenv("HP_LUAPATH") or "/usr/lib/homeproxy") .. "/?.lua;" .. package.path

local hp  = require("homeproxy")
local uci = require("uci").cursor(os.getenv("HP_CONFDIR") or "/etc/config")

local UCICONFIG = "homeproxy"
local UCISERVER = "server"
uci:load(UCICONFIG)

local OUT_PATH = hp.RUN_DIR .. "/meow-s.yaml"
local UNSUPPORTED_PATH = hp.RUN_DIR .. "/unsupported-nodes.json"

local function strToInt(v) return hp.strToInt(v) end
local function isEmpty(v) return hp.isEmpty(v) end
local function push(t, v) t[#t + 1] = v end

local log_level = uci:get(UCICONFIG, UCISERVER, "log_level") or "warn"
if log_level == "fatal" or log_level == "panic" then log_level = "error" end
if log_level == "trace" then log_level = "debug" end

local self_mark = strToInt(uci:get(UCICONFIG, "infra", "self_mark")) or 100
if self_mark < 0 or self_mark > 4294967295 then
	io.stderr:write("homeproxy: WARNING: infra.self_mark=" .. tostring(self_mark)
		.. " is out of u32 range -- using 100\n")
	self_mark = 100
end
local ipv6_support = hp.uci_true(uci:get(UCICONFIG, "config", "ipv6_support"))

local max_connections, tcp_idle_timeout, tcp_keepalive = hp.read_ram_knobs(uci, UCICONFIG)

-- Ports the co-located client instance already owns (spec 5): a listener
-- asked to bind one would fail at runtime (meow skips the listener, the
-- process stays up), so warn at generation time. The API controller port
-- is hardcoded in generate_client.lua.
local reserved_ports = { [19290] = true }
for opt, def in pairs({ mixed_port = 5330, redirect_port = 5331, dns_port = 5333, v6_port = 5334 }) do
	reserved_ports[strToInt(uci:get(UCICONFIG, "infra", opt)) or def] = true
end

-- Listen address for every emitted listener: dual-stack wildcard while
-- ipv6_support=1, IPv4-only wildcard otherwise (a "::" bind with IPv6
-- disabled would be a dead listener).
local listen_addr = ipv6_support and "::" or "0.0.0.0"

-- Drop any stale output first: an abort mid-generation must not leave an
-- old meow-s.yaml for init.d's existence check to pick up. RUN_DIR is
-- created up front so both outputs below can always write.
os.remove(OUT_PATH)
hp.mkdir_p(hp.RUN_DIR)

local wan_dns = hp.get_wan_dns(uci)
if isEmpty(wan_dns) then wan_dns = "223.5.5.5" end

-- spec 5 cipher set for the ss listener (errata: xchacha20 removed).
-- Measured against the local v0.24.0 reference binary (Windows release
-- build, `full listener-shadowsocks`): `meow -t` accepts ANY cipher
-- string in a listener (config validation never parses it -- the probe
-- passes even for stream ciphers), but at runtime bind the shadowsocks
-- crate's CipherKind::from_str runs and this build lacks `v1-aead-extra`,
-- so 'xchacha20-ietf-poly1305' is rejected with "unknown cipher" -- a
-- zombie listener. It is therefore NOT in the set below: sections using
-- it go through standard quarantine like any other unsupported cipher.
local SS_LISTENER_CIPHERS = {
	["aes-128-gcm"] = true,
	["aes-256-gcm"] = true,
	["chacha20-ietf-poly1305"] = true,
	["2022-blake3-aes-128-gcm"] = true,
	["2022-blake3-aes-256-gcm"] = true,
	["2022-blake3-chacha20-poly1305"] = true,
}

-- Quarantine records, same file shape as the other writers (spec 4.6,
-- U2 merge format): {name,type,reason,source,role}. Server records carry
-- source="uci" + role="server".
local unsupported = {}
local function record_skip(cfg, reason)
	local name = tostring(cfg[".name"] or "?")
	io.stderr:write("homeproxy: WARNING: server section '" .. name
		.. "' skipped: " .. reason .. "\n")
	push(unsupported, {
		name = name,
		type = tostring(cfg.type or "unknown"),
		reason = reason,
		source = "uci",
		role = "server",
	})
end

local function flush_unsupported()
	if not hp.flush_unsupported(UNSUPPORTED_PATH, unsupported, function(e) return e.role ~= "server" end) then
		io.stderr:write("homeproxy: WARNING: failed to write " .. UNSUPPORTED_PATH .. "\n")
	end
end

local listeners = {}
local used_ports = {}

uci:foreach(UCICONFIG, UCISERVER, function(cfg)
	if not hp.uci_true(cfg.enabled) then return end
	local name = tostring(cfg[".name"] or "?")

	-- meow's server side is shadowsocks-only (spec 5/D12); every other
	-- enabled server type is a quarantine case.
	if cfg.type ~= "shadowsocks" then
		record_skip(cfg, string.format(
			"server type '%s' is not supported by meow (shadowsocks listeners only)",
			tostring(cfg.type)))
		return
	end

	local cipher = cfg.shadowsocks_encrypt_method
	if isEmpty(cipher) then
		record_skip(cfg, "missing shadowsocks_encrypt_method")
		return
	end
	if not SS_LISTENER_CIPHERS[cipher] then
		record_skip(cfg, string.format(
			"shadowsocks cipher '%s' is not in the meow listener cipher set", tostring(cipher)))
		return
	end

	if isEmpty(cfg.password) then
		record_skip(cfg, "missing password")
		return
	end
	-- 2022-blake3 ciphers: require strict standard padded base64 of the exact
	-- key length (URL-safe or unpadded base64 fails runtime bind).
	if cipher:sub(1, 12) == "2022-blake3-" then
		local need = (cipher == "2022-blake3-aes-128-gcm") and 16 or 32
		local pwd = cfg.password
		local decoded = type(pwd) == "string"
			and (#pwd % 4 == 0)
			and pwd:match("^[A-Za-z0-9%+/]+=?=?$")
			and hp.decodeBase64Str(pwd) or nil
		if not decoded or #decoded ~= need then
			record_skip(cfg, string.format(
				"shadowsocks %s requires a standard base64 key of %d bytes", cipher, need))
			return
		end
	end

	local port = strToInt(cfg.port)
	if not port or not hp.validation("port", cfg.port) then
		record_skip(cfg, "missing or invalid port '" .. tostring(cfg.port) .. "'")
		return
	end
	-- meow hard-fails `meow -t` on duplicate listener ports (Class A), so
	-- a colliding section is skipped here instead.
	if used_ports[port] then
		record_skip(cfg, string.format(
			"port %d already used by server section '%s'", port, used_ports[port]))
		return
	end
	-- An infra-reserved port is not a quarantine case (the listener is
	-- still emitted per spec) but its bind will fail at runtime while the
	-- client instance owns the port -- make that visible now.
	if reserved_ports[port] then
		io.stderr:write("homeproxy: WARNING: server section '" .. name
			.. "': port " .. port .. " collides with a homeproxy infra/api port"
			.. " (5330/5331/5333/5334/19290) -- listener bind will fail at runtime\n")
	end
	-- server.address is silently ignored by design: listeners always bind
	-- the wildcard so relayed LAN/WAN clients can reach them. Say so.
	if not isEmpty(cfg.address) then
		io.stderr:write("homeproxy: WARNING: server section '" .. name
			.. "': address '" .. tostring(cfg.address) .. "' ignored, binding "
			.. listen_addr .. "\n")
	end

	local listener = {
		name = "cfg-" .. name .. "-in",
		type = "shadowsocks",
		listen = listen_addr,
		port = port,
		cipher = cipher,
		password = cfg.password,
		udp = true,     -- meow default is already true; emit it explicitly (spec 5)
	}
	-- The hysteria_obfs_* UCI fields double as the SS simple-obfs source
	-- (spec 5). meow's server-side codec needs only the mode (http|tls);
	-- anything else would hard-fail `meow -t`, so it is dropped with a
	-- warning rather than emitted.
	local obfs_mode = cfg.hysteria_obfs_type
	if not isEmpty(obfs_mode) then
		if obfs_mode == "http" or obfs_mode == "tls" then
			listener["simple-obfs"] = { enable = true, mode = obfs_mode }
		else
			io.stderr:write("homeproxy: WARNING: server section '" .. name
				.. "': hysteria_obfs_type '" .. tostring(obfs_mode)
				.. "' is not a meow simple-obfs mode (http|tls) -- obfs dropped\n")
		end
	end

	used_ports[port] = name
	push(listeners, listener)
end)

flush_unsupported()

if #listeners == 0 then
	-- Leave no output behind (the stale file was already removed above).
	-- Exit code contract (C2): rc=2 -- no usable listener (no enabled
	-- server section at all, or every enabled section landed in
	-- quarantine): a definitional skip, init.d logs it and continues
	-- with the client config. rc=1 is reserved for hard errors (the
	-- atomic_write failure below).
	os.exit(2)
end

local config = {
	mode = "rule",
	["log-level"] = log_level,
	ipv6 = ipv6_support,
	["routing-mark"] = self_mark,
	-- RAM hardening, same top-level keys as meow-c.yaml
	-- (generate_client.lua): logbook persists events under <home>, which
	-- is tmpfs (= RAM) on this target -- ~3-4MB for a record nothing on
	-- the router reads. max-connections/tcp-keepalive/tcp-idle-timeout
	-- bound zombie TCP conns. The SS listener entries carry no
	-- per-listener max-connections: the client emits that only on its
	-- tproxy entries, and the top-level value is already the named-
	-- listener default these entries inherit.
	logbook = { enable = false },
	-- traffic-ledger (upstream >=0.27, on by default) records per-day
	-- traffic under <home>/traffic/ -- NAND/tmpfs burn nothing reads.
	["traffic-ledger"] = { enable = false },
	["max-connections"] = max_connections,
	["tcp-keepalive"] = tcp_keepalive,
	["tcp-idle-timeout"] = tcp_idle_timeout,
	-- No external-controller: it would collide with the client instance on
	-- 127.0.0.1:19290 (spec 5). dns.listen is likewise omitted -- the
	-- resolver exists for SS target domain resolution only (12-Q8:
	-- measured, `dns.enable` without `listen` passes `meow -t`).
	dns = { enable = true, nameserver = { "udp://" .. hp.bracket_v6(wan_dns) } },
	listeners = listeners,
	-- Inbound traffic terminates here and egresses via DIRECT.
	rules = { "MATCH,DIRECT" },
}

if not hp.atomic_write(OUT_PATH, hp.encode_json(config)) then
	io.stderr:write("homeproxy: ERROR: failed to write " .. OUT_PATH .. "\n")
	os.exit(1)
end
