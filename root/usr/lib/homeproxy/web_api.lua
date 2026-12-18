#!/usr/bin/lua
-- SPDX-License-Identifier: GPL-2.0-only
-- HomeProxy web UI CGI backend (Lua 5.1). Served by uhttpd on LAN only.
-- Replaces the legacy 1,048-line shell CGI; reuses homeproxy.lua, luci.json,
-- and uci directly for safe JSON encoding, strict IP/CIDR/DNS/URL validation,
-- same-FS atomic file writes, and bounded concurrency.

package.path = (os.getenv("HP_LUAPATH") or os.getenv("HP_LIB_DIR") or "/usr/lib/homeproxy") .. "/?.lua;" .. package.path

local hp  = require("homeproxy")
local uci = require("uci").cursor(os.getenv("HP_CONFDIR") or "/etc/config")

local CONF     = "homeproxy"
local LIB_DIR  = os.getenv("HP_LIB_DIR") or "/usr/lib/homeproxy"
local RES_DIR  = os.getenv("HP_RES_DIR") or (hp.HP_DIR .. "/resources")
local RUN_DIR  = hp.RUN_DIR
local LOG_PATH = RUN_DIR .. "/meow-c.log"
local MAIN_LOG = RUN_DIR .. "/" .. CONF .. ".log"
local LOCK_DIR = RUN_DIR .. "/uci-write.lock.d"
local API_URL  = "http://127.0.0.1:19290"
local TEST_URL = "http://www.gstatic.com/generate_204"
local MAX_BODY = 262144

-- ---------------------------------------------------------------------------
-- HTTP / JSON response helpers
-- ---------------------------------------------------------------------------
local function write_hdr(ctype)
	io.write(ctype .. "\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n\r\n")
end

local function json_raw(s)
	write_hdr("Content-Type: application/json")
	io.write(s)
	if s:sub(-1) ~= "\n" then io.write("\n") end
	io.flush()
end

local function json_obj(tbl)
	json_raw(hp.encode_json_raw(tbl))
end

local function json_err(msg)
	json_obj({ ok = false, error = tostring(msg) })
	os.exit(0)
end

local function text_out(s)
	write_hdr("Content-Type: text/plain; charset=utf-8")
	io.write(s or "")
	io.flush()
end

-- ---------------------------------------------------------------------------
-- Query & body parsing
-- ---------------------------------------------------------------------------
local Q = { action = "", lines = 80, name = "" }
do
	local qs = os.getenv("QUERY_STRING") or ""
	for kv in qs:gmatch("[^&]+") do
		local k, v = kv:match("^([^=]+)=(.*)$")
		if k == "action" then Q.action = v
		elseif k == "name" then Q.name = v
		elseif k == "lines" then
			local n = tonumber(v:match("^%d+$") or "")
			if n then
				if n > 2000 then n = 2000 end
				if n < 1 then n = 80 end
				Q.lines = n
			end
		end
	end
end

local function read_required_body()
	local raw_cl = os.getenv("CONTENT_LENGTH") or ""
	if not raw_cl:match("^%d+$") then
		json_err("missing or invalid Content-Length")
	end
	local cl = tonumber(raw_cl)
	if not cl or cl > MAX_BODY then
		json_err("request body too large")
	end
	if cl == 0 then return "" end
	return io.read(cl) or ""
end

-- ---------------------------------------------------------------------------
-- Security gates: strict Origin/Referer + Host check & POST/Content-Type check
-- ---------------------------------------------------------------------------
local WRITE_ACTIONS = {
	set_main_node = true, set_routing_mode = true, set_lan_proxy = true,
	set_direct_list = true, set_proxy_list = true, set_direct_ips = true,
	set_proxy_ips = true, set_subscription_urls = true, set_dns = true,
	subscribe = true, restart = true, add_node = true,
}

local function check_origin()
	local host = os.getenv("HTTP_HOST") or ""
	if host == "" then
		json_err("Host header required")
	end
	local oh = os.getenv("HTTP_ORIGIN")
	if not oh or oh == "" then oh = os.getenv("HTTP_REFERER") end
	if not oh or oh == "" then
		json_err("Origin or Referer header required")
	end
	local ohost = oh:match("^[hH][tT][tT][pP][sS]?://([^/]+)")
	if not ohost or ohost == "" or ohost:lower() ~= host:lower() then
		json_err("cross-origin request rejected")
	end
end

if Q.action ~= "" and Q.action ~= "help" then
	check_origin()
end

if WRITE_ACTIONS[Q.action] then
	-- Fail-closed when REQUEST_METHOD is absent (never default to POST).
	local method = os.getenv("REQUEST_METHOD") or ""
	if method ~= "POST" then
		json_err("POST required (got " .. (method ~= "" and method or "none") .. ")")
	end
	local ctype = os.getenv("CONTENT_TYPE") or ""
	if not ctype:lower():match("^application/json") then
		json_err("Content-Type: application/json required")
	end
end

-- ---------------------------------------------------------------------------
-- Runtime / service helpers
-- ---------------------------------------------------------------------------
local function resolve_init()
	for _, p in ipairs({ "/etc/init.d/" .. CONF, "/data/other_vol/homeproxy/init.d/" .. CONF }) do
		local rc = os.execute("[ -x " .. hp.shellQuote(p) .. " ]")
		if rc == 0 or rc == true then return p end
	end
	return "/etc/init.d/" .. CONF
end

local function exec_rc(cmd)
	local rc = os.execute(cmd)
	if rc == true then return 0 end
	if type(rc) == "number" then
		return (rc >= 256) and math.floor(rc / 256) or rc
	end
	return 1
end

local function do_restart()
	local init = hp.shellQuote(resolve_init())
	local rc = exec_rc(init .. " restart >/dev/null 2>&1")
	if rc ~= 0 and rc ~= 2 then
		rc = exec_rc(init .. " start >/dev/null 2>&1")
	end
	return rc == 0 or rc == 2
end

local function proc_running(pat)
	local qp = hp.shellQuote(pat)
	-- Callers should pass a bracket-trick pattern (e.g. "[m]eow -f ...") so
	-- neither pgrep -f nor ps ww matches the sh -c wrapper itself.
	local rc = os.execute(
		"if command -v pgrep >/dev/null 2>&1; then pgrep -f " .. qp .. " >/dev/null 2>&1; " ..
		"else (ps ww 2>/dev/null || ps w 2>/dev/null) | awk -v pat=" .. qp ..
		" -v me=\"$$\" '$0 ~ pat && $0 !~ /awk -v pat=/ && $1 ~ /^[0-9]+$/ && $1 != me {f=1} END{exit !f}'; fi")
	return rc == 0 or rc == true
end

local function with_uci_write(fn)
	local ok, r1, r2 = hp.with_lock(LOCK_DIR, function()
		-- Keep uci:revert strictly inside LOCK_DIR: libuci revert wipes the
		-- global /tmp/.uci/homeproxy delta file, so calling it outside the
		-- lock would clobber a concurrent writer's staged changes.
		local pok, res, err = pcall(function()
			uci:load(CONF)
			local r, e = fn()
			if e then return nil, e end
			if not uci:commit(CONF) then return nil, "uci commit failed" end
			return r, nil
		end)
		if not pok then
			pcall(function() uci:revert(CONF) end)
			return nil, tostring(res)
		end
		if err then
			pcall(function() uci:revert(CONF) end)
			return nil, err
		end
		return res, nil
	end, 15, 120)
	if not ok then
		if r1 == "lock busy" then json_err("uci lock busy — retry") end
		json_err(tostring(r1))
	end
	if r2 then json_err(r2) end
	return r1
end

-- ---------------------------------------------------------------------------
-- IP / CIDR interval overlap & canonicalization helpers
-- ---------------------------------------------------------------------------
local function parse_ipv4_num(s)
	if type(s) ~= "string" then return nil end
	local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	-- Reject leading zeros (octal ambiguity in inet_aton).
	for _, p in ipairs({ a, b, c, d }) do
		if #p > 1 and p:sub(1, 1) == "0" then return nil end
	end
	a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
	if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
	return ((a * 256 + b) * 256 + c) * 256 + d
end

local function v4_cidr_range(num, mask)
	local blk = 2 ^ (32 - mask)
	local start = math.floor(num / blk) * blk
	return start, start + blk - 1
end

local function num_to_ipv4(n)
	local a = math.floor(n / 16777216) % 256
	local b = math.floor(n / 65536) % 256
	local c = math.floor(n / 256) % 256
	local d = n % 256
	return string.format("%d.%d.%d.%d", a, b, c, d)
end

-- Reserved / private / bogon IPv4 intervals as {start, end}.
local RESERVED_V4 = {}
do
	local specs = {
		{ "0.0.0.0", 8 }, { "10.0.0.0", 8 }, { "100.64.0.0", 10 },
		{ "127.0.0.0", 8 }, { "169.254.0.0", 16 }, { "172.16.0.0", 12 },
		{ "192.0.0.0", 24 }, { "192.0.2.0", 24 }, { "192.31.196.0", 24 },
		{ "192.52.193.0", 24 }, { "192.88.99.0", 24 }, { "192.168.0.0", 16 },
		{ "192.175.48.0", 24 }, { "198.18.0.0", 15 }, { "198.51.100.0", 24 },
		{ "203.0.113.0", 24 }, { "224.0.0.0", 3 },
	}
	for _, sp in ipairs(specs) do
		local s, e = v4_cidr_range(parse_ipv4_num(sp[1]), sp[2])
		RESERVED_V4[#RESERVED_V4 + 1] = { s, e }
	end
end

-- Parse IPv6 literal into 8 16-bit integer groups (g[1]..g[8]).
local function parse_ipv6_groups(s)
	if not hp.validation("ip6addr", s) then return nil end
	local work = s:lower()
	local v4_tail
	if work:find(".", 1, true) then
		local v4 = work:match(":(%d+%.%d+%.%d+%.%d+)$")
		local n4 = v4 and parse_ipv4_num(v4)
		if not n4 then return nil end
		v4_tail = { math.floor(n4 / 65536) % 65536, n4 % 65536 }
		-- Preserve trailing "::" (e.g. "2001:67c::1.2.3.4" -> "2001:67c::").
		work = work:sub(1, #work - #v4)
	end
	local head_s, tail_s = work:match("^(.-)::(.*)$")
	local head, tail = {}, {}
	if head_s then
		for p in head_s:gmatch("[^:]+") do head[#head + 1] = tonumber(p, 16) end
		for p in tail_s:gmatch("[^:]+") do tail[#tail + 1] = tonumber(p, 16) end
	else
		for p in work:gmatch("[^:]+") do head[#head + 1] = tonumber(p, 16) end
	end
	if v4_tail then
		if head_s then
			tail[#tail + 1] = v4_tail[1]; tail[#tail + 1] = v4_tail[2]
		else
			head[#head + 1] = v4_tail[1]; head[#head + 1] = v4_tail[2]
		end
	end
	local fill = 8 - #head - #tail
	if (head_s and fill < 1) or (not head_s and fill ~= 0) then return nil end
	local g = {}
	for _, x in ipairs(head) do g[#g + 1] = x end
	for _ = 1, fill do g[#g + 1] = 0 end
	for _, x in ipairs(tail) do g[#g + 1] = x end
	return (#g == 8) and g or nil
end

-- Exact 128-bit prefix overlap: two IPv6 CIDRs overlap iff their first
-- min(m1, m2) bits are identical (pure Lua 5.1, no bitops required).
local function v6_cidr_overlaps(g1, m1, g2, m2)
	local bits = (m1 < m2) and m1 or m2
	local full = math.floor(bits / 16)
	for i = 1, full do
		if g1[i] ~= g2[i] then return false end
	end
	local rem = bits % 16
	if rem > 0 then
		local div = 2 ^ (16 - rem)
		if math.floor(g1[full + 1] / div) ~= math.floor(g2[full + 1] / div) then
			return false
		end
	end
	return true
end

local RESERVED_V6 = {}
do
	local specs = {
		{ "::", 96 },             -- unspecified (::/128), loopback (::1/128), v4-compatible
		{ "::ffff:0:0", 96 },     -- IPv4-mapped
		{ "64:ff9b::", 96 },      -- NAT64 WKP
		{ "100::", 64 },          -- discard-only
		{ "2001:db8::", 32 },     -- documentation
		{ "fc00::", 7 },          -- ULA
		{ "fe80::", 10 },         -- link-local
		{ "fec0::", 10 },         -- site-local (deprecated)
		{ "ff00::", 8 },          -- multicast
	}
	for _, sp in ipairs(specs) do
		RESERVED_V6[#RESERVED_V6 + 1] = { parse_ipv6_groups(sp[1]), sp[2] }
	end
end

local own_v4_nums, own_v6_groups
local function load_own_ips()
	if own_v4_nums then return end
	own_v4_nums, own_v6_groups = {}, {}
	local h = io.popen("ip -o addr show 2>/dev/null")
	if not h then return end
	for line in h:lines() do
		local a = line:match("inet6?%s+(%S+)")
		if a then
			a = a:gsub("/.*$", ""):gsub("%%.*$", "")
			local n4 = parse_ipv4_num(a)
			if n4 then
				own_v4_nums[#own_v4_nums + 1] = n4
			else
				local g6 = parse_ipv6_groups(a)
				if g6 then own_v6_groups[#own_v6_groups + 1] = g6 end
			end
		end
	end
	h:close()
end

local function v4_cidr_is_reserved(num, mask)
	local s, e = v4_cidr_range(num, mask)
	for _, r in ipairs(RESERVED_V4) do
		if s <= r[2] and r[1] <= e then return true end
	end
	load_own_ips()
	for _, own in ipairs(own_v4_nums) do
		if s <= own and own <= e then return true end
	end
	return false
end

local function v6_cidr_is_reserved(g, mask)
	for _, r in ipairs(RESERVED_V6) do
		if v6_cidr_overlaps(g, mask, r[1], r[2]) then return true end
	end
	load_own_ips()
	for _, own in ipairs(own_v6_groups) do
		if v6_cidr_overlaps(g, mask, own, 128) then return true end
	end
	return false
end

local function canon_ip_display(ip)
	if ip:find(":", 1, true) then return ip end
	local base, mstr = ip:match("^([^/]+)/(%d+)$")
	if not base then return ip end
	local m = tonumber(mstr)
	if not m or m >= 32 or m < 1 then return base end
	local num = parse_ipv4_num(base)
	if not num then return ip end
	local net = v4_cidr_range(num, m)
	return num_to_ipv4(net) .. "/" .. tostring(m)
end

-- ---------------------------------------------------------------------------
-- DNS / hostname validation (aligned with generate_client.lua)
-- ---------------------------------------------------------------------------
local NONURL_DNS_KEYWORDS = {
	wan = true, ["local"] = true, system = true, dhcp = true,
	["system-dns"] = true, ["default-dns"] = true,
}

local function is_numeric_addr_form(s)
	for part in s:gmatch("[^%.]+") do
		if not (part:match("^%d+$") or part:match("^0[xX]%x+$")) then return false end
	end
	return s ~= "" and not s:find("..", 1, true) and s:sub(1, 1) ~= "." and s:sub(-1) ~= "."
end

local function is_plain_hostname(s)
	if is_numeric_addr_form(s) then return false end
	return hp.validation("hostname", s) == true
end

local function dns_detour_ok(tag)
	if tag == "GLOBAL" or tag == "DIRECT" then return true end
	uci:load(CONF)
	local rmode = uci:get(CONF, "config", "routing_mode") or "bypass_mainland_china"
	if tag == "main-out" then
		if rmode == "custom" then return false end
		local mn = uci:get(CONF, "config", "main_node")
		if hp.isEmpty(mn) or mn == "urltest" then return true end
		return uci:get(CONF, mn, "type") ~= "block"
	elseif tag == "main-udp-out" then
		if rmode == "custom" then return false end
		local mun = uci:get(CONF, "config", "main_udp_node")
		if mun == "urltest" then return true end
		if hp.isEmpty(mun) or mun == "same" then return false end
		if mun == uci:get(CONF, "config", "main_node") then return false end
		local sec = uci:get_all(CONF, mun)
		return type(sec) == "table" and sec[".type"] == "node" and sec.type ~= "block"
	end
	local name = tag:match("^cfg%-(.+)%-out$")
	if name then
		local sec = uci:get_all(CONF, name)
		if type(sec) ~= "table" then return false end
		if sec[".type"] == "node" then
			local mt = sec.type
			return mt ~= nil and mt ~= "" and mt ~= "direct" and mt ~= "block" and mt ~= "dns"
		elseif sec[".type"] == "routing_node" then
			return rmode == "custom" and not hp.isEmpty(sec.node)
		end
	end
	return false
end

local function validate_dns_server(v)
	if not v or v == "" then json_err("DNS server is required") end
	if v:find('[\\"\'%s%c]') then json_err("bad characters in DNS URL") end
	if NONURL_DNS_KEYWORDS[v:lower()] then return end
	local proto, rest = v:match("^([A-Za-z][A-Za-z0-9+%.%-]*)://(.+)$")
	if proto then
		proto = proto:lower()
		if proto ~= "udp" and proto ~= "tcp" and proto ~= "tls" and proto ~= "https" then
			json_err("unsupported DNS protocol: " .. proto)
		end
		local hpos = rest:find("#", 1, true)
		if hpos then
			local dtag = rest:sub(hpos + 1)
			rest = rest:sub(1, hpos - 1)
			if dtag == "" or dtag:find("[^A-Za-z0-9_%.%-]") then
				json_err("bad DNS URL tag: " .. dtag)
			end
			if dtag:find("#", 1, true) then json_err("bad DNS URL: extra '#'") end
			if (proto == "udp" or proto == "tcp") and not dns_detour_ok(dtag) then
				json_err("unknown DNS detour: " .. dtag)
			end
		end
		if proto == "https" then
			if rest:find("?", 1, true) then json_err("bad DNS URL: '?query' is not supported") end
		else
			if rest:find("[/%?]") then json_err("bad DNS URL path for " .. proto) end
		end
		local auth = rest:match("^([^/]*)") or ""
		if auth == "" or auth:sub(-1) == ":" then json_err("empty DNS host/port: " .. auth) end
		local dh, dport
		if auth:sub(1, 1) == "[" then
			-- Strict bracketed IPv6: closing ']' must be end of authority or followed by ':port'.
			local inner, after = auth:match("^%[([^%]]+)%](.*)$")
			if not inner then json_err("bad bracketed DNS host: " .. auth) end
			if not hp.validation("ip6addr", inner) then
				json_err("bracketed DNS host must be IPv6: " .. auth)
			end
			if after ~= "" then
				dport = after:match("^:(%d+)$")
				if not dport then json_err("bad DNS port after ']': " .. auth) end
			end
			dh = inner
		elseif select(2, auth:gsub(":", "")) >= 2 then
			json_err("IPv6 DNS host must be [bracketed]: " .. auth)
		elseif auth:find(":", 1, true) then
			dh, dport = auth:match("^([^:]+):(.+)$")
			if not dh or not dport then json_err("bad DNS authority: " .. auth) end
		else
			dh = auth
		end
		if dport and not hp.validation("port", dport) then
			json_err("bad DNS port: " .. tostring(dport))
		end
		if hp.is_local_host(dh, true) then json_err("DNS host must not be loopback/link-local/router: " .. dh) end
		if not (parse_ipv4_num(dh) or hp.validation("ip6addr", dh) or is_plain_hostname(dh)) then
			json_err("bad DNS host: " .. dh)
		end
	else
		if hp.is_local_host(v, true) then json_err("DNS server must not be loopback/link-local/router: " .. v) end
		if not (parse_ipv4_num(v) or hp.validation("ip6addr", v) or is_plain_hostname(v)) then
			json_err("DNS must be an IP, hostname, keyword or proto:// URL (got: " .. v .. ")")
		end
	end
end

-- ---------------------------------------------------------------------------
-- Action handlers
-- ---------------------------------------------------------------------------
local act = Q.action

if act == "state" or act == "status" then
	uci:load(CONF)
	local running = proc_running("[m]eow -f " .. RUN_DIR .. "/meow-")
	local bin = hp.meow_bin()
	local vr = hp.executeCommand(hp.shellQuote(bin) .. " --version")
	local version = ""
	if (vr.exitcode == 0 or vr.exitcode == true) and vr.stdout ~= "" then
		local first_line = vr.stdout:match("^([^\r\n]+)") or ""
		version = first_line:match("(%S+)%s*$") or ""
	end
	if version == "" then
		local cr = hp.executeCommand("curl -sf --max-time 2 " .. hp.shellQuote(API_URL .. "/version"))
		if (cr.exitcode == 0 or cr.exitcode == true) and cr.stdout ~= "" then
			local ok, j = pcall(hp.decode_json, cr.stdout)
			if ok and type(j) == "table" and type(j.version) == "string" then
				version = j.version
			end
		end
	end
	version = version:gsub("^v", "")
	if version == "" then version = "unknown" end

	local pm = uci:get(CONF, "config", "proxy_mode")
	if pm ~= "redirect" and pm ~= "tproxy" and pm ~= "redirect_tproxy" then
		pm = "redirect_tproxy"
	end
	json_obj({
		ok = true,
		running = running,
		version = version,
		main_node = uci:get(CONF, "config", "main_node") or "nil",
		custom_config = uci:get(CONF, "config", "custom_config") or "",
		routing_mode = uci:get(CONF, "config", "routing_mode") or "bypass_mainland_china",
		proxy_mode = pm,
		lan_proxy_mode = uci:get(CONF, "control", "lan_proxy_mode") or "disabled",
		enabled = uci:get(CONF, "config", "enabled") or "1",
	})

elseif act == "config" or act == "settings" then
	uci:load(CONF)
	local KEEP = {
		config = { main_node = 1, main_udp_node = 1, custom_config = 1, routing_mode = 1, proxy_mode = 1,
			enabled = 1, ipv6_support = 1, dns_server = 1, china_dns_server = 1, routing_port = 1 },
		subscription = { subscription_url = 1, update_via_proxy = 1, user_agent = 1,
			packet_encoding = 1, filter_nodes = 1, filter_keywords = 1, allow_insecure = 1 },
		control = { lan_proxy_mode = 1, lan_proxy_ipv4_ips = 1, lan_proxy_ipv6_ips = 1,
			lan_proxy_mac_addrs = 1, lan_direct_ipv4_ips = 1, lan_direct_ipv6_ips = 1,
			lan_direct_mac_addrs = 1, lan_global_proxy_ipv4_ips = 1,
			lan_global_proxy_ipv6_ips = 1, lan_global_proxy_mac_addrs = 1,
			wan_proxy_ipv4_ips = 1, wan_proxy_ipv6_ips = 1,
			wan_direct_ipv4_ips = 1, wan_direct_ipv6_ips = 1 },
		node = { label = 1, type = 1, grouphash = 1 },
		infra = { mixed_port = 1, redirect_port = 1, dns_port = 1,
			v6_port = 1, dns_redirect = 1, udp_timeout = 1 },
	}
	local unsupported = {}
	do
		local raw = hp.readfile(RUN_DIR .. "/unsupported-nodes.json")
		local ok, list = pcall(hp.decode_json, raw or "")
		if ok and type(list) == "table" then
			for _, e in ipairs(list) do
				if type(e) == "table" and type(e.name) == "string" and e.role ~= "server" then
					unsupported[e.name] = e.reason or true
				end
			end
		end
	end
	local values = {}
	for name, s in pairs(uci:get_all(CONF) or {}) do
		local t = s[".type"]
		-- Match node sections by .type FIRST so a node named "config"/"infra"
		-- is never misprojected as a singleton section.
		local keep = (t == "node") and KEEP.node or (t == "homeproxy" and KEEP[name]) or nil
		if keep then
			local proj = { [".type"] = t }
			for k in pairs(keep) do
				if s[k] ~= nil then proj[k] = s[k] end
			end
			if t == "node" and unsupported[name] ~= nil then
				proj.unsupported = unsupported[name]
			end
			values[name] = proj
		end
	end
	json_raw(hp.encode_json({ ok = true, values = values }))

elseif act == "add_node" then
	local body = read_required_body()
	local tmp = "/tmp/.hp_add_" .. tostring(hp.getpid()) .. "_" .. tostring(math.random(100000, 999999))
	if not hp.writefile(tmp, body) then json_err("temp write failed") end
	local r = hp.executeCommand("lua " .. hp.shellQuote(LIB_DIR .. "/add_nodes.lua") .. " < " .. hp.shellQuote(tmp))
	os.remove(tmp)
	if hp.isEmpty(r.stdout) then json_err("node import failed") end
	json_raw(r.stdout)

elseif act == "set_main_node" then
	uci:load(CONF)
	local cc = uci:get(CONF, "config", "custom_config")
	if type(cc) == "string" and cc ~= "" then
		json_err("config.custom_config is active (" .. cc .. "); edit custom config instead of main_node")
	end
	local body = read_required_body():gsub("[\r\n]", ""):gsub("^node=", "")
	if body == "" then json_err("missing node") end
	if body ~= "nil" and body ~= "urltest" and body:find("[^A-Za-z0-9_%-]") then
		json_err("invalid node name")
	end
	with_uci_write(function()
		if body ~= "nil" and body ~= "urltest" then
			local sec = uci:get_all(CONF, body)
			if type(sec) ~= "table" or sec[".type"] ~= "node" then
				return nil, "no such node: " .. body
			end
		end
		if not uci:set(CONF, "config", "main_node", body) then
			return nil, "uci set failed"
		end
		return true
	end)
	if not do_restart() then json_err("config saved but service restart failed") end
	json_obj({ ok = true, main_node = body })

elseif act == "set_routing_mode" then
	local body = read_required_body():gsub("[\r\n]", ""):gsub("^mode=", "")
	local valid = { bypass_mainland_china = true, global = true, gfwlist = true, proxy_mainland_china = true, custom = true }
	if not valid[body] then json_err("bad routing_mode: " .. body) end
	with_uci_write(function()
		if not uci:set(CONF, "config", "routing_mode", body) then
			return nil, "uci set failed"
		end
		return true
	end)
	if not do_restart() then json_err("config saved but service restart failed") end
	json_obj({ ok = true, routing_mode = body })

elseif act == "set_lan_proxy" then
	local body = read_required_body():gsub("[\r\n]", ""):gsub("^mode=", "")
	local valid = { disabled = true, only_proxy = true, listed_only = true, except_listed = true }
	if not valid[body] then json_err("bad lan_proxy_mode: " .. body) end
	with_uci_write(function()
		if not uci:set(CONF, "control", "lan_proxy_mode", body) then
			return nil, "uci set failed"
		end
		return true
	end)
	if not do_restart() then json_err("config saved but service restart failed") end
	json_obj({ ok = true, lan_proxy_mode = body })

elseif act == "get_domain_lists" then
	uci:load(CONF)
	local d = hp.readfile(RES_DIR .. "/direct_list.txt") or ""
	local x = hp.readfile(RES_DIR .. "/proxy_list.txt") or ""
	local function uci_list(opt)
		local v = uci:get(CONF, "control", opt)
		if type(v) == "table" then return v end
		if type(v) == "string" and v ~= "" then return { v } end
		return {}
	end
	local d4, d6 = uci_list("wan_direct_ipv4_ips"), uci_list("wan_direct_ipv6_ips")
	local p4, p6 = uci_list("wan_proxy_ipv4_ips"), uci_list("wan_proxy_ipv6_ips")
	local function join2(a, b)
		local out = {}
		for _, v in ipairs(a) do out[#out + 1] = v end
		for _, v in ipairs(b) do out[#out + 1] = v end
		return table.concat(out, "\n")
	end
	local function set_extras(setname, static_list)
		local r = hp.executeCommand("ipset list " .. hp.shellQuote(setname))
		if not (r.exitcode == 0 or r.exitcode == true) then return {} end
		local seen = {}
		for _, ip in ipairs(static_list) do seen[canon_ip_display(ip)] = true end
		local extras, in_members = {}, false
		for line in r.stdout:gmatch("[^\r\n]+") do
			if line:match("^Members:") then
				in_members = true
			elseif in_members then
				local tok = line:match("^(%S+)")
				if tok then
					local c = canon_ip_display(tok)
					if not seen[c] then extras[#extras + 1] = c end
				end
			end
		end
		return extras
	end
	local sd = join2(set_extras("homeproxy_wan_direct4", d4), set_extras("homeproxy_wan_direct6", d6))
	local sp = join2(set_extras("homeproxy_wan_proxy4", p4), set_extras("homeproxy_wan_proxy6", p6))
	json_obj({
		ok = true,
		direct = d,
		proxy = x,
		direct_ips = join2(d4, d6),
		proxy_ips = join2(p4, p6),
		seeded_direct = sd,
		seeded_proxy = sp,
	})

elseif act == "set_direct_list" or act == "set_proxy_list" then
	local file = (act == "set_direct_list") and "direct_list.txt" or "proxy_list.txt"
	local body = read_required_body():gsub("\r", "")
	local out, bad = {}, {}
	for line in (body .. "\n"):gmatch("([^\n]*)\n") do
		local s = hp.trim(line) or ""
		if s ~= "" then
			if s:sub(1, 1) == "#" then
				out[#out + 1] = s
			else
				-- Accept plain domains (reject bare IPv4, empty labels, '/', spaces).
				if is_plain_hostname(s) then
					out[#out + 1] = s
				else
					bad[#bad + 1] = s:gsub("[^A-Za-z0-9%._,%-]", "?")
				end
			end
		end
	end
	if #bad > 0 then
		json_err("invalid domain line(s): " .. table.concat(bad, ","))
	end
	hp.mkdir_p(RES_DIR)
	local dst = RES_DIR .. "/" .. file
	local payload = (#out > 0) and (table.concat(out, "\n") .. "\n") or ""
	if not hp.atomic_write(dst, payload) then
		json_err("write failed")
	end
	os.execute("chmod 0644 " .. hp.shellQuote(dst) .. " 2>/dev/null")
	if not do_restart() then json_err("list saved but service restart failed") end
	json_obj({ ok = true, file = file })

elseif act == "set_direct_ips" or act == "set_proxy_ips" then
	local k4 = (act == "set_direct_ips") and "wan_direct_ipv4_ips" or "wan_proxy_ipv4_ips"
	local k6 = (act == "set_direct_ips") and "wan_direct_ipv6_ips" or "wan_proxy_ipv6_ips"
	local body = read_required_body():gsub("\r", "")
	local v4, v6, bad = {}, {}, {}
	for line in (body .. "\n"):gmatch("([^\n]*)\n") do
		local s = hp.trim(line) or ""
		if s ~= "" and s:sub(1, 1) ~= "#" then
			local base, mstr = s, nil
			local slash = s:find("/", 1, true)
			local mask_ok = true
			if slash then
				base = s:sub(1, slash - 1)
				mstr = s:sub(slash + 1)
				if not mstr:match("^[1-9]%d*$") then mask_ok = false end
			end
			local n4 = mask_ok and parse_ipv4_num(base) or nil
			if n4 then
				local mask = mstr and tonumber(mstr) or 32
				if mask < 1 or mask > 32 or v4_cidr_is_reserved(n4, mask) then
					bad[#bad + 1] = s:gsub("[^A-Za-z0-9:%.,/%-]", "?")
				else
					v4[#v4 + 1] = s
				end
			else
				local g6 = mask_ok and parse_ipv6_groups(base) or nil
				if g6 then
					local mask = mstr and tonumber(mstr) or 128
					if mask < 1 or mask > 128 or v6_cidr_is_reserved(g6, mask) then
						bad[#bad + 1] = s:gsub("[^A-Za-z0-9:%.,/%-]", "?")
					else
						v6[#v6 + 1] = s
					end
				else
					bad[#bad + 1] = s:gsub("[^A-Za-z0-9:%.,/%-]", "?")
				end
			end
		end
	end
	if #bad > 0 then
		json_err("invalid line(s) — global IP/CIDR only, no private/bogon: " .. table.concat(bad, ","))
	end
	with_uci_write(function()
		if #v4 > 0 then
			if not uci:set(CONF, "control", k4, v4) then return nil, "uci set failed" end
		else
			uci:delete(CONF, "control", k4)
		end
		if #v6 > 0 then
			if not uci:set(CONF, "control", k6, v6) then return nil, "uci set failed" end
		else
			uci:delete(CONF, "control", k6)
		end
		return true
	end)
	if not do_restart() then json_err("list saved but service restart failed") end
	json_obj({ ok = true, list = k4 })

elseif act == "set_subscription_urls" then
	local body = read_required_body():gsub("\r", "")
	local urls, bad = {}, {}
	for line in (body .. "\n"):gmatch("([^\n]*)\n") do
		local s = hp.trim(line) or ""
		if s ~= "" then
			local ok_u = false
			if not s:find('[%s%c\\]') and (s:match("^https?://") or s:match("^sip008://")) then
				local u = hp.parseURL(s)
				if u and u.hostname and not hp.is_local_url(s)
					and (parse_ipv4_num(u.hostname) or hp.validation("ip6addr", u.hostname) or is_plain_hostname(u.hostname)) then
					ok_u = true
				end
			end
			if ok_u then
				urls[#urls + 1] = s
			else
				bad[#bad + 1] = s:gsub("[^A-Za-z0-9%._:/?=&%%~%-]", "?")
			end
		end
	end
	if #bad > 0 then
		json_err("invalid URL(s): " .. table.concat(bad, ",") .. " (must start with http(s):// or sip008://)")
	end
	with_uci_write(function()
		if #urls > 0 then
			if not uci:set(CONF, "subscription", "subscription_url", urls) then
				return nil, "uci set failed"
			end
		else
			uci:delete(CONF, "subscription", "subscription_url")
		end
		return true
	end)
	json_obj({ ok = true, count = #urls })

elseif act == "set_dns" then
	local body = read_required_body():gsub("\r", "")
	local lines = hp.split(body, "\n")
	local proxy_dns = hp.trim(lines[1] or "") or ""
	local china_dns = hp.trim(lines[2] or "") or ""
	validate_dns_server(proxy_dns)
	validate_dns_server(china_dns)
	with_uci_write(function()
		if not uci:set(CONF, "config", "dns_server", proxy_dns)
			or not uci:set(CONF, "config", "china_dns_server", china_dns) then
			return nil, "uci set failed"
		end
		return true
	end)
	if not do_restart() then json_err("config saved but service restart failed") end
	json_obj({ ok = true, proxy_dns = proxy_dns, china_dns = china_dns })

elseif act == "ping_node" then
	local name = Q.name
	local tag
	if name == "" then json_err("missing name")
	elseif name == "nil" then json_err("nothing to ping")
	elseif name == "urltest" then tag = "main-out"
	elseif name:find("[^A-Za-z0-9_%-]") then json_err("invalid node name")
	elseif name:match("%-out$") or name == "GLOBAL" or name == "DIRECT" or name == "REJECT" then tag = name
	else tag = "cfg-" .. name .. "-out" end

	local vr = hp.executeCommand("curl -sf --max-time 2 " .. hp.shellQuote(API_URL .. "/version"))
	if not (vr.exitcode == 0 or vr.exitcode == true) then
		json_err("clash api not reachable (run: homeproxy generate && homeproxy restart)")
	end
	local tmp = "/tmp/.hp_pn_" .. tostring(hp.getpid()) .. "_" .. tostring(math.random(100000, 999999))
	local pr = hp.executeCommand(string.format(
		"curl -s --max-time 8 -o %s -w '%%{http_code}' %s",
		hp.shellQuote(tmp), hp.shellQuote(API_URL .. "/proxies/" .. tag .. "/delay?url=" .. TEST_URL .. "&timeout=5000")))
	local resp = hp.readfile(tmp) or ""
	os.remove(tmp)
	local code = hp.trim(pr.stdout) or "000"
	if code ~= "200" then
		local errs = {
			["404"] = "node not found",
			["503"] = "unreachable",
			["504"] = "timeout",
			["400"] = "bad request",
			["000"] = "clash api not reachable (run: homeproxy generate && homeproxy restart)",
		}
		json_err(errs[code] or ("delay probe failed (HTTP " .. code .. ")"))
	end
	local ok, j = pcall(hp.decode_json, resp)
	local ms = (ok and type(j) == "table" and type(j.delay) == "number") and j.delay or nil
	if not ms then json_err("invalid delay response") end
	json_obj({ ok = true, node = name, delay = ms })

elseif act == "ping_nodes" or act == "ping_all" then
	local vr = hp.executeCommand("curl -sf --max-time 2 " .. hp.shellQuote(API_URL .. "/version"))
	if not (vr.exitcode == 0 or vr.exitcode == true) then
		json_err("clash api not reachable (run: homeproxy generate && homeproxy restart)")
	end
	uci:load(CONF)
	local sects = {}
	uci:foreach(CONF, "node", function(s)
		if type(s[".name"]) == "string" and s[".name"] ~= "" then
			sects[#sects + 1] = s[".name"]
		end
	end)
	local tags = { "main-out", "main-udp-out" }
	for _, s in ipairs(sects) do tags[#tags + 1] = "cfg-" .. s .. "-out" end

	local tmp = "/tmp/hp_ping_" .. tostring(hp.getpid()) .. "_" .. tostring(math.random(100000, 999999))
	hp.mkdir_p(tmp)
	local taglist = tmp .. "/tags"
	hp.writefile(taglist, table.concat(tags, "\n") .. "\n")

	-- Bounded concurrency (max 8 parallel curl probes) with explicit child PID
	-- tracking: NEVER use `kill 0` here because uhttpd forks CGI in its own
	-- process group and `kill 0` would take down uhttpd itself.
	local batch_sh = string.format([[
tmp=%s
pids=""
trap 'for p in $pids; do kill "$p" 2>/dev/null; done; rm -rf "$tmp" 2>/dev/null; exit 1' TERM INT PIPE
n=0
while IFS= read -r tag; do
	[ -n "$tag" ] || continue
	curl -s --max-time 8 -o "$tmp/$tag" -w '%%{http_code}' "%s/proxies/$tag/delay?url=%s&timeout=5000" >"$tmp/$tag.code" 2>/dev/null &
	pids="$pids $!"
	n=$((n + 1))
	if [ "$n" -ge 8 ]; then wait; pids=""; n=0; fi
done < "$tmp/tags"
wait
]], hp.shellQuote(tmp), API_URL, TEST_URL)
	os.execute(batch_sh)

	local function read_delay(tag)
		local code = hp.trim(hp.readfile(tmp .. "/" .. tag .. ".code") or "")
		if code ~= "200" then return "null" end
		local ok, j = pcall(hp.decode_json, hp.readfile(tmp .. "/" .. tag) or "")
		if ok and type(j) == "table" and type(j.delay) == "number" then
			return tostring(math.floor(j.delay))
		end
		return "null"
	end

	local parts = {}
	for _, s in ipairs(sects) do
		parts[#parts + 1] = hp.encode_json_raw(s) .. ":" .. read_delay("cfg-" .. s .. "-out")
	end
	for _, t in ipairs({ "main-out", "main-udp-out" }) do
		parts[#parts + 1] = hp.encode_json_raw(t) .. ":" .. read_delay(t)
	end
	os.execute("rm -rf " .. hp.shellQuote(tmp) .. " 2>/dev/null")
	json_raw('{"ok":true,"results":{' .. table.concat(parts, ",") .. '}}')

elseif act == "connectivity" then
	uci:load(CONF)
	local mixed_port = hp.strToInt(uci:get(CONF, "infra", "mixed_port")) or 5330
	local tmp = "/tmp/hp_conn_" .. tostring(hp.getpid()) .. "_" .. tostring(math.random(100000, 999999))
	hp.mkdir_p(tmp)
	local sh = string.format([[
tmp=%s
pids=""
trap 'for p in $pids; do kill "$p" 2>/dev/null; done; rm -rf "$tmp" 2>/dev/null; exit 1' TERM INT PIPE
curl -s -o /dev/null --max-time 8 -x "http://127.0.0.1:%d" -w '%%{http_code} %%{time_starttransfer}' %s >"$tmp/google" 2>/dev/null &
pids="$pids $!"
curl -s -o /dev/null --max-time 8 -w '%%{http_code} %%{time_starttransfer}' "http://www.baidu.com/" >"$tmp/baidu" 2>/dev/null &
pids="$pids $!"
wait
]], hp.shellQuote(tmp), mixed_port, hp.shellQuote(TEST_URL))
	os.execute(sh)

	local function parse_conn(fname)
		local raw = hp.readfile(tmp .. "/" .. fname) or ""
		local code, t = raw:match("^(%d+)%s+([%d%.]+)")
		code = code or "000"
		local ok = code:match("^[23]%d%d$") ~= nil
		local ms = (ok and tonumber(t)) and tostring(math.floor(tonumber(t) * 1000)) or "null"
		return string.format('{"ok":%s,"code":%s,"ms":%s}', ok and "true" or "false", hp.encode_json_raw(code), ms)
	end
	local g_json = parse_conn("google")
	local b_json = parse_conn("baidu")
	os.execute("rm -rf " .. hp.shellQuote(tmp) .. " 2>/dev/null")
	json_raw('{"ok":true,"google":' .. g_json .. ',"baidu":' .. b_json .. '}')

elseif act == "subscribe" then
	uci:load(CONF)
	local cc = uci:get(CONF, "config", "custom_config")
	if type(cc) == "string" and cc ~= "" then
		json_err("config.custom_config is active (" .. cc .. "); subscriptions are managed outside UCI")
	end
	local logs = {}
	local ok_m = hp.with_lock(LOCK_DIR, function()
		local r = hp.executeCommand("lua " .. hp.shellQuote(LIB_DIR .. "/migrate_config.lua") .. " 2>&1")
		if r.stdout ~= "" then logs[#logs + 1] = r.stdout end
		if r.stderr ~= "" then logs[#logs + 1] = r.stderr end
	end, 15, 120)
	if not ok_m then logs[#logs + 1] = "migrate skipped: uci lock busy\n" end

	local r = hp.executeCommand("lua " .. hp.shellQuote(LIB_DIR .. "/update_subscriptions.lua") .. " 2>&1")
	if r.stdout ~= "" then logs[#logs + 1] = r.stdout end
	if r.stderr ~= "" then logs[#logs + 1] = r.stderr end
	local all_lines = {}
	for l in table.concat(logs, ""):gmatch("[^\r\n]+") do all_lines[#all_lines + 1] = l end
	local start = (#all_lines > 20) and (#all_lines - 19) or 1
	local tail = {}
	for i = start, #all_lines do tail[#tail + 1] = all_lines[i] end
	local out = table.concat(tail, "\n")

	if r.exitcode == 0 or r.exitcode == true then
		json_obj({ ok = true, output = out })
	else
		local rc = (type(r.exitcode) == "number" and r.exitcode >= 256) and math.floor(r.exitcode / 256) or tostring(r.exitcode)
		json_obj({ ok = false, error = "subscription update failed (rc=" .. tostring(rc) .. ")", output = out })
	end

elseif act == "restart" then
	if not do_restart() then json_err("service restart failed") end
	json_obj({ ok = true, restarted = true })

elseif act == "log" then
	local function tail_file(path, n)
		local r = hp.executeCommand("tail -n " .. tostring(n) .. " " .. hp.shellQuote(path))
		if (r.exitcode == 0 or r.exitcode == true) and r.stdout ~= "" then return r.stdout end
		return nil
	end
	local sections = {}
	local m = tail_file(MAIN_LOG, Q.lines)
	if m then sections[#sections + 1] = "== " .. CONF .. ".log ==\n" .. m end
	local c = tail_file(LOG_PATH, Q.lines)
	if c then sections[#sections + 1] = "== meow-c.log ==\n" .. c end
	text_out((#sections > 0) and table.concat(sections, "\n") or "(no log yet)")

elseif act == "" or act == "help" then
	text_out("HomeProxy API. actions: state status config settings set_main_node set_routing_mode set_lan_proxy get_domain_lists set_direct_list set_proxy_list set_direct_ips set_proxy_ips set_subscription_urls set_dns add_node ping_node ping_nodes ping_all connectivity subscribe restart log")

else
	json_err("unknown action: " .. act)
end
