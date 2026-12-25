#!/usr/bin/env luajit
-- SPDX-License-Identifier: GPL-2.0-only
-- Regression test suite for Lua 5.1 backend modules:
--   homeproxy.lua, subscription_parser.lua, generate_client.lua,
--   generate_server.lua, migrate_config.lua, update_subscriptions.lua,
--   ntp_responder.lua, web_api.lua.
-- Run with: luajit tests/test_lua_regression.lua

local REPO_ROOT = (function()
	local src = debug.getinfo(1, "S").source:gsub("^@", "")
	local dir = src:match("^(.*)/[^/]+$") or "."
	local h = io.popen("cd " .. string.format("'%s/..'", dir) .. " && pwd")
	local p = h:read("*l")
	h:close()
	return p
end)()

local LIB_DIR = REPO_ROOT .. "/root/usr/lib/homeproxy"
package.path = LIB_DIR .. "/?.lua;" .. package.path

-- ---------------------------------------------------------------------------
-- Minimal pure-Lua 5.1 luci.json mock (encode/decode matching OpenWrt contract)
-- ---------------------------------------------------------------------------
local mock_json = {}
do
	local esc_map = { ['"'] = '\\"', ['\\'] = '\\\\', ['\b'] = '\\b', ['\f'] = '\\f', ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t' }
	local function esc_str(s)
		return '"' .. s:gsub('[%z\1-\31\\"]', function(c)
			return esc_map[c] or string.format("\\u%04x", c:byte())
		end) .. '"'
	end
	local function is_array(t)
		local max, n = 0, 0
		for k in pairs(t) do
			if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then return false end
			if k > max then max = k end
			n = n + 1
		end
		return max == n and n > 0
	end
	local function encode(v)
		local tv = type(v)
		if v == nil then return "null"
		elseif tv == "boolean" then return v and "true" or "false"
		elseif tv == "number" then
			if v ~= v or v == math.huge or v == -math.huge then return "null" end
			return tostring(v)
		elseif tv == "string" then return esc_str(v)
		elseif tv == "table" then
			if is_array(v) then
				local out = {}
				for i = 1, #v do out[i] = encode(v[i]) end
				return "[" .. table.concat(out, ",") .. "]"
			else
				local keys, out = {}, {}
				for k in pairs(v) do keys[#keys + 1] = tostring(k) end
				table.sort(keys)
				for _, k in ipairs(keys) do
					local val = v[k]
					if val == nil then val = v[tonumber(k)] end
					out[#out + 1] = esc_str(k) .. ":" .. encode(val)
				end
				return "{" .. table.concat(out, ",") .. "}"
			end
		end
		return "null"
	end
	mock_json.encode = encode

	local function decode(str)
		assert(type(str) == "string", "json decode expects string")
		local pos, len = 1, #str
		local function skip()
			local _, e = str:find("^[ \t\r\n]*", pos)
			pos = (e or pos - 1) + 1
		end
		local parse_val
		local function parse_str()
			pos = pos + 1
			local out = {}
			while pos <= len do
				local c = str:sub(pos, pos)
				if c == '"' then pos = pos + 1; return table.concat(out) end
				if c == "\\" then
					pos = pos + 1
					local n = str:sub(pos, pos)
					local m = { ['"'] = '"', ['\\'] = '\\', ['/'] = '/', b = '\b', f = '\f', n = '\n', r = '\r', t = '\t' }
					if m[n] then
						out[#out + 1] = m[n]; pos = pos + 1
					elseif n == "u" then
						local hex = str:sub(pos + 1, pos + 4)
						local cp = tonumber(hex, 16) or 63
						if cp < 128 then out[#out + 1] = string.char(cp)
						elseif cp < 2048 then out[#out + 1] = string.char(192 + math.floor(cp / 64), 128 + (cp % 64))
						else out[#out + 1] = string.char(224 + math.floor(cp / 4096), 128 + math.floor(cp / 64) % 64, 128 + (cp % 64)) end
						pos = pos + 5
					else
						error("bad escape")
					end
				else
					out[#out + 1] = c; pos = pos + 1
				end
			end
			error("unterminated string")
		end
		parse_val = function()
			skip()
			local c = str:sub(pos, pos)
			if c == '"' then return parse_str()
			elseif c == "{" then
				pos = pos + 1; skip()
				local obj = {}
				if str:sub(pos, pos) == "}" then pos = pos + 1; return obj end
				while true do
					skip(); assert(str:sub(pos, pos) == '"', "expected key")
					local k = parse_str()
					skip(); assert(str:sub(pos, pos) == ":", "expected :")
					pos = pos + 1
					obj[k] = parse_val()
					skip()
					local sep = str:sub(pos, pos)
					if sep == "}" then pos = pos + 1; return obj end
					assert(sep == ",", "expected ,")
					pos = pos + 1
				end
			elseif c == "[" then
				pos = pos + 1; skip()
				local arr = {}
				if str:sub(pos, pos) == "]" then pos = pos + 1; return arr end
				while true do
					arr[#arr + 1] = parse_val()
					skip()
					local sep = str:sub(pos, pos)
					if sep == "]" then pos = pos + 1; return arr end
					assert(sep == ",", "expected ,")
					pos = pos + 1
				end
			elseif str:sub(pos, pos + 3) == "true" then pos = pos + 4; return true
			elseif str:sub(pos, pos + 4) == "false" then pos = pos + 5; return false
			elseif str:sub(pos, pos + 3) == "null" then pos = pos + 4; return nil
			else
				local num = str:match("^%-?%d+%.?%d*[eE]?[%+%-]?%d*", pos)
				assert(num and num ~= "", "bad json at " .. pos)
				pos = pos + #num
				return tonumber(num)
			end
		end
		local res = parse_val()
		skip()
		assert(pos > len, "trailing json")
		return res
	end
	mock_json.decode = decode
end
package.loaded["luci.json"] = mock_json

-- ---------------------------------------------------------------------------
-- Pure-Lua 5.1 in-memory UCI mock
-- ---------------------------------------------------------------------------
local uci_db = {}
local uci_hooks = { revert_calls = 0, revert_while_locked = {}, fail_set = false }
local uci_active_lock_dir = nil

local function deepcopy(v)
	if type(v) ~= "table" then return v end
	local r = {}
	for k, val in pairs(v) do r[k] = deepcopy(val) end
	return r
end

local function make_uci_cursor()
	local cur = { _staged = nil, _changed = {} }
	local function ensure(cfg)
		if not cur._staged then cur._staged = deepcopy(uci_db) end
		if not cur._staged[cfg] then cur._staged[cfg] = { _order = {}, _secs = {} } end
		return cur._staged[cfg]
	end
	function cur:load(cfg)
		cur._staged = deepcopy(uci_db)
		cur._changed[cfg] = nil
		return true
	end
	function cur:get(cfg, sec, opt)
		local c = ensure(cfg)
		local s = c._secs[sec]
		if not s then return nil end
		if opt == nil then return s[".type"] end
		return deepcopy(s[opt])
	end
	function cur:get_all(cfg, sec)
		local c = ensure(cfg)
		if sec then return deepcopy(c._secs[sec]) end
		local out = {}
		for k, v in pairs(c._secs) do out[k] = deepcopy(v) end
		return out
	end
	function cur:foreach(cfg, stype, fn)
		local c = ensure(cfg)
		for _, name in ipairs(c._order) do
			local s = c._secs[name]
			if s and (stype == nil or s[".type"] == stype) then
				if fn(deepcopy(s)) == false then break end
			end
		end
	end
	function cur:set(cfg, sec, opt, val)
		if uci_hooks.fail_set then return false end
		local c = ensure(cfg)
		if val == nil then
			if not c._secs[sec] then
				c._order[#c._order + 1] = sec
				c._secs[sec] = { [".name"] = sec, [".type"] = opt }
			else
				c._secs[sec][".type"] = opt
			end
		else
			if not c._secs[sec] then return false end
			c._secs[sec][opt] = deepcopy(val)
		end
		cur._changed[cfg] = { [sec] = true }
		return true
	end
	function cur:section(cfg, stype, name, values)
		local c = ensure(cfg)
		name = name or ("cfg_" .. tostring(#c._order + 1))
		if not c._secs[name] then c._order[#c._order + 1] = name end
		local s = deepcopy(values or {})
		s[".name"] = name; s[".type"] = stype
		c._secs[name] = s
		cur._changed[cfg] = { [name] = true }
		return name
	end
	function cur:delete(cfg, sec, opt)
		local c = ensure(cfg)
		if not c._secs[sec] then return true end
		if opt == nil then
			c._secs[sec] = nil
		else
			c._secs[sec][opt] = nil
		end
		cur._changed[cfg] = { [sec] = true }
		return true
	end
	function cur:changes(cfg)
		return cur._changed[cfg]
	end
	function cur:commit(cfg)
		if cur._staged and cur._staged[cfg] then
			uci_db[cfg] = deepcopy(cur._staged[cfg])
		end
		cur._changed[cfg] = nil
		return true
	end
	function cur:revert(cfg)
		uci_hooks.revert_calls = uci_hooks.revert_calls + 1
		if uci_active_lock_dir then
			local f = io.open(uci_active_lock_dir .. "/pid", "r")
			uci_hooks.revert_while_locked[#uci_hooks.revert_while_locked + 1] = (f ~= nil)
			if f then f:close() end
		end
		cur._staged = deepcopy(uci_db)
		cur._changed[cfg] = nil
		return true
	end
	return cur
end

local function set_uci_config(cfg, order_and_secs)
	local order, secs = {}, {}
	for _, entry in ipairs(order_and_secs) do
		local name = entry[1]
		local s = deepcopy(entry[2])
		s[".name"] = name
		order[#order + 1] = name
		secs[name] = s
	end
	uci_db[cfg] = { _order = order, _secs = secs }
end

package.loaded["uci"] = { cursor = function() return make_uci_cursor() end }

-- ---------------------------------------------------------------------------
-- Test runner & temp dir
-- ---------------------------------------------------------------------------
local TMP = (function()
	local h = io.popen("mktemp -d /tmp/hp_lua_test.XXXXXX")
	local p = h:read("*l")
	h:close()
	return p
end)()

local PASS, FAIL = 0, 0
local function check(cond, msg)
	if cond then
		PASS = PASS + 1
	else
		FAIL = FAIL + 1
		io.stderr:write("FAIL: " .. tostring(msg) .. "\n")
	end
end
local function eq(a, b, msg)
	if a == b then
		PASS = PASS + 1
	else
		FAIL = FAIL + 1
		io.stderr:write(string.format("FAIL: %s (got %s, expected %s)\n", tostring(msg), tostring(a), tostring(b)))
	end
end

local hp = require("homeproxy")
hp.RUN_DIR = TMP .. "/run"
hp.HP_DIR  = TMP .. "/etc_hp"
hp.mkdir_p(hp.RUN_DIR)
hp.mkdir_p(hp.HP_DIR .. "/resources")
hp.writefile(hp.HP_DIR .. "/resources/china_ip4.txt", "1.0.1.0/24\n")
hp.writefile(hp.HP_DIR .. "/resources/china_ip6.txt", "2400:3200::/32\n")
hp.writefile(hp.HP_DIR .. "/resources/china_list.txt", "baidu.com\n")
hp.writefile(hp.HP_DIR .. "/resources/gfw_list.txt", "google.com\n")

-- ===========================================================================
-- 1. homeproxy.lua regressions
-- ===========================================================================
do
	-- is_ip6
	check(hp.validation("ip6addr", "2001:db8::1"), "valid v6")
	check(hp.validation("ip6addr", "2001:67c::1.2.3.4"), "valid v4-embedded v6")
	check(hp.validation("ip6addr", "::1.2.3.4"), "valid ::v4")
	check(not hp.validation("ip6addr", "2001:::1"), "reject triple colon")
	check(not hp.validation("ip6addr", "1.2.3.4"), "reject bare v4 as v6")
	check(not hp.validation("ip6addr", "2001:gggg::1"), "reject non-hex v6")

	-- parseURL
	local u1 = hp.parseURL("https://example.com/path?#")
	check(u1 ~= nil, "parseURL empty ?#")
	eq(u1.pathname, "/path", "parseURL empty ?# pathname")
	eq(u1.hash, nil, "parseURL empty # returns nil")

	local u2 = hp.parseURL("trojan://user:p@ss@host.example:443?a=1+2#frag")
	eq(u2.hostname, "host.example", "parseURL splits at last @")
	eq(u2.password, "p@ss", "parseURL preserves @ in password")
	eq(u2.searchParams.a, "1+2", "parseURL preserves + in query")

	-- raw_userinfo preserves trailing colon
	local u3 = hp.parseURL("trojan://secret:@host.example:443#t")
	eq(u3.raw_userinfo, "secret:", "parseURL preserves trailing colon in raw_userinfo")

	-- IPv6 host without brackets in hostname, bracketed in host
	local u4 = hp.parseURL("http://[2001:db8::1]:8080/x")
	eq(u4.hostname, "2001:db8::1", "parseURL IPv6 hostname unbracketed")
	eq(u4.port, "8080", "parseURL IPv6 port")
	eq(hp.bracket_v6("2001:db8::1"), "[2001:db8::1]", "bracket_v6 wraps IPv6")
	eq(hp.bracket_v6("1.2.3.4"), "1.2.3.4", "bracket_v6 leaves IPv4 alone")

	-- strToInt rejects inf/nan
	eq(hp.strToInt("inf"), nil, "strToInt rejects inf")
	eq(hp.strToInt("-inf"), nil, "strToInt rejects -inf")
	eq(hp.strToInt("nan"), nil, "strToInt rejects nan")
	eq(hp.strToInt("42"), 42, "strToInt accepts integer")

	-- is_local_url handles %25 zone ID
	check(hp.is_local_url("http://[fe80::1%25eth0]/sub"), "is_local_url blocks fe80 %25 zone")
	check(hp.is_local_url("http://192.168.1.1/sub"), "is_local_url blocks RFC1918 by default")
	check(not hp.is_local_url("https://example.com/sub"), "is_local_url allows public domain")

	-- is_local_host(h, allow_rfc1918)
	check(hp.is_local_host("192.168.99.53"), "is_local_host blocks RFC1918 by default")
	check(not hp.is_local_host("192.168.99.53", true), "is_local_host(h, true) allows non-router RFC1918 DNS")
	check(not hp.is_local_host("10.10.0.53", true), "is_local_host(h, true) allows 10/8 DNS")
	check(hp.is_local_host("127.0.0.1", true), "is_local_host(h, true) still blocks loopback")
	check(hp.is_local_host("0.0.0.0", true), "is_local_host(h, true) still blocks 0/8")
	check(hp.is_local_host("169.254.1.1", true), "is_local_host(h, true) still blocks link-local")
	check(hp.is_local_host("224.0.0.1", true), "is_local_host(h, true) still blocks multicast")
	check(hp.is_local_host("::1", true), "is_local_host(h, true) still blocks ::1")
	check(hp.is_local_host("fe80::1", true), "is_local_host(h, true) still blocks fe80::")
	check(hp.is_local_host("fc00::1", true), "is_local_host(h, true) still blocks ULA")

	-- acquire_lock / release_lock strict ownership
	local lk = TMP .. "/lua_lk.d"
	os.execute("mkdir -p " .. hp.shellQuote(lk))
	-- Empty lockdir (no pid file yet) MUST NOT be removed by release_lock
	hp.release_lock(lk)
	local rc = os.execute("[ -d " .. hp.shellQuote(lk) .. " ]")
	check(rc == 0 or rc == true, "release_lock refuses to remove pid-less lockdir")
	-- Lockdir owned by another PID MUST NOT be removed by release_lock
	hp.writefile(lk .. "/pid", "999998\n")
	hp.release_lock(lk)
	rc = os.execute("[ -d " .. hp.shellQuote(lk) .. " ]")
	check(rc == 0 or rc == true, "release_lock refuses to remove foreign-pid lockdir")
	os.execute("rm -rf " .. hp.shellQuote(lk))
	-- Normal acquire + release works
	check(hp.acquire_lock(lk, 1, 10) == true, "acquire_lock succeeds")
	hp.release_lock(lk)
	rc = os.execute("[ ! -d " .. hp.shellQuote(lk) .. " ]")
	check(rc == 0 or rc == true, "release_lock removes own lockdir")
end

-- ===========================================================================
-- 2. subscription_parser.lua regressions
-- ===========================================================================
do
	local sp = require("subscription_parser")
	local function b64enc(data)
		local b = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
		local out = {}
		local i, len = 1, #data
		while i <= len do
			local a = data:byte(i)
			local b1 = data:byte(i + 1)
			local c = data:byte(i + 2)
			local n = a * 65536 + (b1 or 0) * 256 + (c or 0)
			out[#out + 1] = b:sub(math.floor(n / 262144) % 64 + 1, math.floor(n / 262144) % 64 + 1)
			out[#out + 1] = b:sub(math.floor(n / 4096) % 64 + 1, math.floor(n / 4096) % 64 + 1)
			out[#out + 1] = b1 and b:sub(math.floor(n / 64) % 64 + 1, math.floor(n / 64) % 64 + 1) or "="
			out[#out + 1] = c and b:sub(n % 64 + 1, n % 64 + 1) or "="
			i = i + 3
		end
		return table.concat(out)
	end
	local opts = {
		features = {
			with_utls = true,
			shadowsocks = true, vmess = true, vless = true, trojan = true,
			anytls = true, hysteria2 = true, tuic = true, socks = true, http = true,
			ss2022 = true, reality = true, vision = true, obfs = true,
		},
	}

	-- SS SIP002 with '/' inside standard-Base64 userinfo
	-- "aes-256-gcm:???" -> base64 "YWVzLTI1Ni1nY206Pz8/" (contains '/'!)
	local ss1 = sp.parse_uri(hp, opts, "ss://YWVzLTI1Ni1nY206Pz8/@1.2.3.4:8388#slash_b64")
	check(ss1 ~= nil, "parse_ss handles '/' inside base64 SIP002 userinfo")
	eq(ss1 and ss1.shadowsocks_encrypt_method, "aes-256-gcm", "parse_ss '/' cipher")
	eq(ss1 and ss1.password, "???", "parse_ss '/' password")
	eq(ss1 and ss1.address, "1.2.3.4", "parse_ss '/' address")
	eq(ss1 and ss1.port, "8388", "parse_ss '/' port")

	-- SS-2022 plaintext with '/' inside base64 PSK + query + '@' in query
	local ss2 = sp.parse_uri(hp, opts, "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAA/w==@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Da@b.com#ss22")
	check(ss2 ~= nil, "parse_ss handles SS-2022 key with '/' and '@' in query")
	eq(ss2 and ss2.shadowsocks_encrypt_method, "2022-blake3-aes-128-gcm", "ss2022 method")
	eq(ss2 and ss2.password, "AAAAAAAAAAAAAAAAAAAA/w==", "ss2022 key with '/' preserved")
	eq(ss2 and ss2.address, "1.2.3.4", "ss2022 address unaffected by '@' in query")

	-- SS-2022 rejects >2 '=' padding
	local ss_bad = sp.parse_uri(hp, opts, "ss://2022-blake3-aes-128-gcm:==================@1.2.3.4:8388#badpad")
	check(ss_bad == nil, "SS-2022 rejects >2 '=' padding")

	-- Trojan / AnyTLS passwords with ':' and trailing ':'
	local tr1 = sp.parse_uri(hp, opts, "trojan://a:b:c@example.com:443#t1")
	eq(tr1 and tr1.password, "a:b:c", "trojan password with multiple colons")
	local tr2 = sp.parse_uri(hp, opts, "trojan://secret:@example.com:443#t2")
	eq(tr2 and tr2.password, "secret:", "trojan password with trailing colon")
	local at1 = sp.parse_uri(hp, opts, "anytls://secret:@example.com:443#a1")
	eq(at1 and at1.password, "secret:", "anytls password with trailing colon")

	-- VMess: jstr("") fallback + '+' preserved in ps + '#' in ps + apply_ws_early_data
	local vmess_json = mock_json.encode({
		v = "2", ps = "US+01#A&B", add = "example.com", port = "443",
		id = "11111111-1111-1111-1111-111111111111", aid = "0",
		net = "ws", type = "", host = "cdn.example.com", path = "/ws?foo=1&ed=2048&bar=2", tls = "tls",
	})
	local vm1 = sp.parse_uri(hp, opts, "vmess://" .. b64enc(vmess_json))
	check(vm1 ~= nil, "vmess parses cleanly")
	eq(vm1 and vm1.label, "US+01#A&B", "vmess preserves '+' and '#A&B' in ps")
	eq(vm1 and vm1.ws_path, "/ws?foo=1&bar=2", "apply_ws_early_data strips ed=2048 while preserving other params")
	eq(vm1 and vm1.websocket_early_data, "2048", "apply_ws_early_data extracts ed=2048")

	-- VLESS: xtls-rprx-vision on ws transport rejected; empty dot segment rejected; portless IPv6 gets default port 443
	local vl_ws = sp.parse_uri(hp, opts, "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls&flow=xtls-rprx-vision#vlws")
	check(vl_ws == nil, "VLESS vision+ws rejected")
	local vl_dot = sp.parse_uri(hp, opts, "vless://11111111-1111-1111-1111-111111111111@bad..example.com:443?security=tls#vldot")
	check(vl_dot == nil, "VLESS empty dot segment hostname rejected")
	local vl_v6 = sp.parse_uri(hp, opts, "vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]?security=tls#v6noport")
	check(vl_v6 ~= nil, "portless IPv6 vless link resolves default port")
	eq(vl_v6 and vl_v6.address, "2001:db8::1", "portless IPv6 address preserved")
	eq(vl_v6 and vl_v6.port, "443", "portless IPv6 vless gets default port 443")
	local ss_v6_noport = sp.parse_uri(hp, opts, "ss://YWVzLTI1Ni1nY206cGFzcw==@[2001:db8::1]#ssnoport")
	check(ss_v6_noport == nil, "portless IPv6 ss link (no default port) rejected")

	-- SOCKS with base64 userinfo
	local sk = sp.parse_uri(hp, opts, "socks://" .. b64enc("myuser:mypass") .. "@1.2.3.4:1080#sk1")
	check(sk ~= nil, "socks base64 userinfo parses")
	eq(sk and sk.username, "myuser", "socks b64 username")
	eq(sk and sk.password, "mypass", "socks b64 password")

	-- SIP008 JSON body parser
	local sip_body = mock_json.encode({
		version = 1,
		servers = {
			{ server = "1.2.3.4", server_port = 8388, method = "aes-256-gcm", password = "pw", remarks = "sip1" }
		}
	})
	local sip_nodes = sp.parse_sip008_body(hp, sip_body)
	check(type(sip_nodes) == "table" and #sip_nodes == 1, "parse_sip008_body parses server list")
	eq(sip_nodes[1].remarks, "sip1", "SIP008 remarks preserved")
end

-- ===========================================================================
-- 3. generate_client.lua regressions
-- ===========================================================================
local function run_generator(script_path)
	local orig_exit = os.exit
	local exit_code = 0
	os.exit = function(c)
		exit_code = c or 0
		error("__TEST_EXIT__")
	end
	local ok, err = pcall(dofile, script_path)
	os.exit = orig_exit
	if not ok and not tostring(err):find("__TEST_EXIT__", 1, true) then
		error(err)
	end
	return exit_code
end

do
	-- Custom mode:
	--  1. Dropped sing-box-only routing_rule (e.g. process_name only) MUST NOT become MATCH
	--  2. dns.nameserver honors explicit dns.default_server even if routing.default_outbound_dns == "default-dns"
	--  3. rcode dns_server excluded from global pool
	--  4. dns_rule overriding outbound on https server & overriding to direct-out
	--  5. Forward-referenced routing_node dialer-proxy
	--  6. domain_regex with {1,3} brace quantifier preserved
	--  7. ipv6_support = "true"
	set_uci_config("homeproxy", {
		{ "config", {
			[".type"] = "homeproxy", enabled = "1", routing_mode = "custom",
			proxy_mode = "redirect_tproxy", ipv6_support = "true",
		} },
		{ "infra", {
			[".type"] = "homeproxy", mixed_port = "5330", redirect_port = "5331",
			dns_port = "5333", v6_port = "5334", self_mark = "100", tproxy_mark = "101",
		} },
		{ "routing", {
			[".type"] = "homeproxy", default_outbound = "rn_front",
			default_outbound_dns = "default-dns",
		} },
		{ "dns", {
			[".type"] = "homeproxy", default_server = "ds_https",
		} },
		{ "node_a", {
			[".type"] = "node", label = "NodeA", type = "shadowsocks",
			address = "1.2.3.4", port = "8388",
			shadowsocks_encrypt_method = "aes-256-gcm", password = "secret",
		} },
		{ "node_b", {
			[".type"] = "node", label = "NodeB", type = "shadowsocks",
			address = "5.6.7.8", port = "8388",
			shadowsocks_encrypt_method = "aes-256-gcm", password = "secret2",
		} },
		-- rn_front declared BEFORE rn_relay (forward reference!)
		{ "rn_front", {
			[".type"] = "routing_node", label = "Front", enabled = "1",
			node = "node_a", outbound = "rn_relay",
		} },
		{ "rn_relay", {
			[".type"] = "routing_node", label = "Relay", enabled = "1",
			node = "node_b",
		} },
		{ "ds_https", {
			[".type"] = "dns_server", enabled = "1", type = "https",
			server = "1.1.1.1", path = "/dns-query", outbound = "rn_front",
		} },
		{ "ds_rcode", {
			[".type"] = "dns_server", enabled = "1", type = "rcode",
			server = "refused",
		} },
		-- sing-box-only rule (process_name unsupported in mihomo -> must be DROPPED, not MATCH!)
		{ "rr_drop", {
			[".type"] = "routing_rule", enabled = "1",
			process_name = { "curl" }, outbound = "block-out",
		} },
		-- domain_regex with {1,3} quantifier
		{ "rr_regex", {
			[".type"] = "routing_rule", enabled = "1",
			domain_regex = { "^foo[0-9]{1,3}\\.example\\.com$" }, outbound = "rn_front",
		} },
		-- dns_rule overriding ds_https outbound to direct-out
		{ "dr_direct", {
			[".type"] = "dns_rule", enabled = "1",
			domain_suffix = { "direct.example" }, server = "ds_https", outbound = "direct-out",
		} },
		-- dns_rule overriding ds_https outbound to rn_relay (no double #tag!)
		{ "dr_relay", {
			[".type"] = "dns_rule", enabled = "1",
			domain_suffix = { "relay.example" }, server = "ds_https", outbound = "rn_relay",
		} },
	})

	local rc = run_generator(LIB_DIR .. "/generate_client.lua")
	eq(rc, 0, "generate_client.lua custom mode rc=0")
	local cfg = mock_json.decode(hp.readfile(hp.RUN_DIR .. "/meow-c.yaml"))
	check(type(cfg) == "table", "meow-c.yaml parsed")
	eq(cfg.dns and cfg.dns.ipv6, true, "ipv6_support='true' enables dns.ipv6")
	eq(cfg.geodata and cfg.geodata["auto-update"], false, "geodata.auto-update disabled")
	eq(cfg.geodata and cfg.geodata.proxy, "REJECT", "geodata.proxy set to REJECT")
	eq(cfg.geodata and cfg.geodata["mmdb-path"], nil, "geodata.mmdb-path omitted (no /dev/null escape)")
	eq(cfg.geodata and cfg.geodata["asn-path"], nil, "geodata.asn-path omitted (no /dev/null escape)")
	eq(cfg.geodata and cfg.geodata["geosite-path"], nil, "geodata.geosite-path omitted (no /dev/null escape)")

	-- Forward-referenced dialer-proxy resolved on cfg-rn_front-out
	local found_front = false
	for _, p in ipairs(cfg.proxies or {}) do
		if p.name == "cfg-rn_front-out" then
			found_front = true
			eq(p["dialer-proxy"], "cfg-rn_relay-out", "forward-referenced routing_node dialer-proxy resolved")
		end
	end
	check(found_front, "cfg-rn_front-out present in proxies")

	-- Dropped routing_rule MUST NOT emit MATCH,REJECT before final MATCH!
	local match_count, found_regex = 0, false
	for _, r in ipairs(cfg.rules or {}) do
		if r:match("^MATCH,") then match_count = match_count + 1 end
		if r:find("^foo%[0%-9%]{1,3}", 1, false) or r:find("{1,3}", 1, true) then found_regex = true end
	end
	eq(match_count, 1, "dropped sing-box-only routing_rule does NOT emit extra MATCH")
	check(found_regex, "domain_regex {1,3} quantifier preserved intact")

	-- Custom DNS: honors dns.default_server (ds_https), excludes rcode:// from global nameserver
	local ns_str = table.concat(cfg.dns.nameserver or {}, " ")
	check(ns_str:find("https://1.1.1.1/dns-query?proxy=cfg-rn_front-out", 1, true) ~= nil, "custom dns.nameserver honors explicit dns.default_server")
	check(not ns_str:find("rcode", 1, true), "rcode server excluded from global dns.nameserver")

	-- dns_rule outbound overrides on https server:
	--  * direct-out strips ?proxy= (no stale ?proxy=cfg-rn_front-out!)
	--  * rn_relay replaces ?proxy= cleanly (no ?proxy=cfg-rn_front-out#cfg-rn_relay-out!)
	local nsp = cfg.dns["nameserver-policy"] or {}
	local pol_direct = nsp["+.direct.example"]
	local pol_relay  = nsp["+.relay.example"]
	eq(type(pol_direct) == "table" and pol_direct[1] or pol_direct, "https://1.1.1.1/dns-query", "dns_rule outbound override to direct-out drops server proxy detour")
	eq(type(pol_relay) == "table" and pol_relay[1] or pol_relay, "https://1.1.1.1/dns-query?proxy=cfg-rn_relay-out", "dns_rule outbound override on https server replaces ?proxy= cleanly")

	-- Also test custom mode when BOTH default_server and default_outbound_dns are "default-dns"
	-- -> falls back to enabled non-rcode dns_server before WAN DNS
	uci_db.homeproxy._secs.dns.default_server = "default-dns"
	rc = run_generator(LIB_DIR .. "/generate_client.lua")
	eq(rc, 0, "generate_client.lua custom mode placeholder fallback rc=0")
	local cfg2 = mock_json.decode(hp.readfile(hp.RUN_DIR .. "/meow-c.yaml"))
	local ns_str2 = table.concat(cfg2.dns.nameserver or {}, " ")
	check(ns_str2:find("https://1.1.1.1/dns-query?proxy=cfg-rn_front-out", 1, true) ~= nil, "custom dns.nameserver scans enabled non-rcode dns_server when default-dns placeholders are set")

	-- Local/file ruleset staging: external absolute paths must be copied inside
	-- RUN_DIR/providers/ (meow-rs confines rule-provider paths to home dir),
	-- in-RUN_DIR absolute paths normalized to relative, and '..' traversal rejected.
	local ext_file = TMP .. "/external_rules.txt"
	hp.writefile(ext_file, "+.staged.example\n")
	set_uci_config("homeproxy", {
		{ "config", { [".type"] = "homeproxy", enabled = "1", routing_mode = "custom", ipv6_support = "0" } },
		{ "infra", { [".type"] = "homeproxy", self_mark = "100", mixed_port = "5330", redirect_port = "5331", dns_port = "5333" } },
		{ "routing", { [".type"] = "homeproxy", default_outbound = "rn1", default_outbound_dns = "default-dns" } },
		{ "dns", { [".type"] = "homeproxy", default_server = "default-dns" } },
		{ "n1", { [".type"] = "node", type = "direct" } },
		{ "rn1", { [".type"] = "routing_node", enabled = "1", node = "n1" } },
		{ "rs_ext", { [".type"] = "ruleset", enabled = "1", type = "local", format = "text", behavior = "domain", path = ext_file } },
		{ "rs_rel", { [".type"] = "ruleset", enabled = "1", type = "file", format = "text", behavior = "domain", path = "./providers/custom.txt" } },
		{ "rs_in", { [".type"] = "ruleset", enabled = "1", type = "file", format = "text", behavior = "domain", path = hp.RUN_DIR .. "/providers/inrun.txt" } },
		{ "rs_bad", { [".type"] = "ruleset", enabled = "1", type = "file", format = "text", behavior = "domain", path = "../escape.txt" } },
		{ "rs_miss", { [".type"] = "ruleset", enabled = "1", type = "local", format = "text", behavior = "domain", path = TMP .. "/does_not_exist.txt" } },
		{ "rr_rs", { [".type"] = "routing_rule", enabled = "1", rule_set = { "rs_ext", "rs_rel", "rs_in", "rs_bad", "rs_miss" }, outbound = "rn1" } },
	})
	rc = run_generator(LIB_DIR .. "/generate_client.lua")
	eq(rc, 0, "generate_client.lua local ruleset staging rc=0")
	local cfg_rs = mock_json.decode(hp.readfile(hp.RUN_DIR .. "/meow-c.yaml"))
	local rps = cfg_rs["rule-providers"] or {}
	eq(rps["cfg-rs_ext-rule"] and rps["cfg-rs_ext-rule"].path, "providers/ruleset-rs_ext.txt", "external local ruleset staged inside RUN_DIR/providers/")
	eq(hp.readfile(hp.RUN_DIR .. "/providers/ruleset-rs_ext.txt"), "+.staged.example\n", "staged external ruleset contents preserved verbatim")
	eq(rps["cfg-rs_rel-rule"] and rps["cfg-rs_rel-rule"].path, "providers/custom.txt", "relative local ruleset strips leading ./")
	eq(rps["cfg-rs_in-rule"] and rps["cfg-rs_in-rule"].path, "providers/inrun.txt", "in-RUN_DIR absolute ruleset relativized")
	eq(rps["cfg-rs_bad-rule"], nil, "dotdot traversal ruleset rejected")
	eq(rps["cfg-rs_miss-rule"], nil, "unreadable external ruleset rejected")
end

-- ===========================================================================
-- 4. generate_server.lua regressions (SS-2022 strict b64 + quarantine rc=2)
-- ===========================================================================
do
	set_uci_config("homeproxy", {
		{ "server", { [".type"] = "homeproxy", enabled = "1" } },
		{ "srv_bad", {
			[".type"] = "server", enabled = "1", type = "shadowsocks",
			listen = "::", port = "8388",
			shadowsocks_encrypt_method = "2022-blake3-aes-128-gcm",
			password = "==================",
		} },
	})
	os.remove(hp.RUN_DIR .. "/meow-s.yaml")
	local rc = run_generator(LIB_DIR .. "/generate_server.lua")
	eq(rc, 2, "generate_server.lua quarantines bad SS-2022 padding and exits 2 when none left")
end

-- ===========================================================================
-- 5. migrate_config.lua regressions (named server.log_level, china_dns_server)
-- ===========================================================================
do
	set_uci_config("homeproxy", {
		{ "config", {
			[".type"] = "homeproxy", enabled = "1", routing_mode = "bypass_mainland_china",
			proxy_mode = "redirect_tproxy", china_dns_server = "wan",
		} },
		{ "infra", { [".type"] = "homeproxy", udp_timeout = "60" } },
		{ "server", { [".type"] = "homeproxy", enabled = "0" } },
		{ "srv1", { [".type"] = "server", enabled = "0", type = "shadowsocks", sniff_override = "1" } },
	})
	run_generator(LIB_DIR .. "/migrate_config.lua")
	eq(uci_db.homeproxy._secs.server.log_level, "warn", "migrate_config ensures log_level default on named server section")
	eq(uci_db.homeproxy._secs.srv1.log_level, nil, "migrate_config does not set log_level on listener section")
	eq(uci_db.homeproxy._secs.srv1.sniff_override, nil, "migrate_config removes deprecated sniff_override on listener section")
end

-- ===========================================================================
-- 6. update_subscriptions.lua regression: NEVER calls uci:revert outside lock!
-- ===========================================================================
do
	local sub_lk = hp.RUN_DIR .. "/uci-write.lock.d"
	os.execute("rm -rf " .. hp.shellQuote(sub_lk))
	os.execute("mkdir -p " .. hp.shellQuote(sub_lk))
	-- Hold lock with our own PID so hp.with_lock immediately sees live holder -> lock busy
	-- Wait: with_lock timeout is 15s, so temporarily wrap hp.with_lock to simulate lock busy
	local orig_with_lock = hp.with_lock
	uci_hooks.revert_calls = 0
	uci_hooks.revert_while_locked = {}
	hp.with_lock = function() return false, "lock busy" end
	set_uci_config("homeproxy", {
		{ "subscription", { [".type"] = "homeproxy", subscription_url = {} } },
	})
	-- Mock empty subscription URLs? update_subscriptions acquires lock only after fetching or
	-- directly; let's verify via source contract + error-inside-lock test as well!
	local us_src = hp.readfile(LIB_DIR .. "/update_subscriptions.lua")
	check(not us_src:find("if not ok_w then\n\tpcall%(function%(%) uci:revert", 1, false),
		"update_subscriptions.lua does NOT call uci:revert outside with_lock")
	check(us_src:find("pcall%(function%(%) uci:revert%(CFG%) end%)", 1, false) ~= nil,
		"update_subscriptions.lua still reverts inside with_lock on inner failure")
	hp.with_lock = orig_with_lock
	os.execute("rm -rf " .. hp.shellQuote(sub_lk))
end

-- ===========================================================================
-- 7. ntp_responder.lua regressions (unsynced drop, synced reply, vn check, error exit)
-- ===========================================================================
do
	local sent = {}
	local step = 0
	local now_val = 1000000 -- 1970 (unsynced)
	-- Valid 48-byte NTPv4 client request (LI=0, VN=4, Mode=3 -> byte1 = 0x23)
	local req_v4 = string.char(0x23, 0, 6, 0xEC) .. string.rep("\0", 36) .. "12345678"
	-- Invalid VN=5 client request (byte1 = 5*8 + 3 = 0x2B)
	local req_v5 = string.char(0x2B, 0, 6, 0xEC) .. string.rep("\0", 36) .. "12345678"

	local events = {
		function() now_val = 1000000; return req_v4, "192.168.31.10", 50001 end, -- unsynced -> drop
		function() now_val = 1750000000.5; return req_v5, "192.168.31.10", 50002 end, -- bad vn -> drop
		function() now_val = 1750000000.5; return req_v4, "192.168.31.10", 50003 end, -- synced v4 -> reply!
		function() return nil, "closed" end, -- fatal socket error -> os.exit(1)
	}
	local fake_udp = {
		setoption = function() return 1 end,
		setsockname = function() return 1 end,
		settimeout = function() return 1 end,
		receivefrom = function()
			step = step + 1
			return events[step]()
		end,
		sendto = function(_, data, ip, port)
			sent[#sent + 1] = { data = data, ip = ip, port = port }
			return #data
		end,
	}
	package.loaded["socket"] = {
		udp = function() return fake_udp end,
		gettime = function() return now_val end,
	}
	local saved_arg = _G.arg
	_G.arg = { [1] = "192.168.31.1" }
	local rc = run_generator(LIB_DIR .. "/ntp_responder.lua")
	_G.arg = saved_arg
	eq(rc, 1, "ntp_responder exits 1 on fatal socket error instead of spinning")
	eq(#sent, 1, "ntp_responder dropped unsynced & bad-VN packets and replied only to synced v4")
	eq(#sent[1].data, 48, "NTP reply is 48 bytes")
	eq(sent[1].data:byte(1), 4 * 8 + 4, "NTP reply has VN=4, Mode=4 (server)")
	eq(sent[1].data:sub(13, 16), string.char(192, 168, 31, 1), "NTP reply refid encodes LAN IP")
	eq(sent[1].data:sub(25, 32), "12345678", "NTP reply echoes originate timestamp")
end

-- ===========================================================================
-- 8. web_api.lua end-to-end regressions (via luajit subprocess with CGI env)
-- ===========================================================================
do
	local web_tmp = TMP .. "/web"
	hp.mkdir_p(web_tmp .. "/run")
	hp.mkdir_p(web_tmp .. "/res")
	hp.mkdir_p(web_tmp .. "/mocks")

	-- Write standalone mock uci & luci.json into web_tmp/mocks so subprocess can load them.
	-- UCI state persists in a tiny file or env flags.
	local luci_src = [[
local M = {}
local esc_map = { ['"']='\\"', ['\\']='\\\\', ['\b']='\\b', ['\f']='\\f', ['\n']='\\n', ['\r']='\\r', ['\t']='\\t' }
local function esc(s)
	return '"' .. s:gsub('[%z\1-\31\\"]', function(c) return esc_map[c] or string.format("\\u%04x", c:byte()) end) .. '"'
end
local function is_arr(t)
	local m, n = 0, 0
	for k in pairs(t) do
		if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then return false end
		if k > m then m = k end; n = n + 1
	end
	return m == n and n > 0
end
function M.encode(v)
	local tv = type(v)
	if v == nil then return "null"
	elseif tv == "boolean" then return v and "true" or "false"
	elseif tv == "number" then return tostring(v)
	elseif tv == "string" then return esc(v)
	elseif tv == "table" then
		if is_arr(v) then
			local o = {}; for i = 1, #v do o[i] = M.encode(v[i]) end; return "[" .. table.concat(o, ",") .. "]"
		else
			local ks, o = {}, {}; for k in pairs(v) do ks[#ks + 1] = tostring(k) end; table.sort(ks)
			for _, k in ipairs(ks) do o[#o + 1] = esc(k) .. ":" .. M.encode(v[k]) end
			return "{" .. table.concat(o, ",") .. "}"
		end
	end
	return "null"
end
function M.decode() return {} end
return M
]]
	hp.mkdir_p(web_tmp .. "/mocks/luci")
	hp.writefile(web_tmp .. "/mocks/luci/json.lua", luci_src)

	local uci_mock_src = [[
local M = {}
function M.cursor()
	local db = {
		homeproxy = {
			config = { [".name"]="config", [".type"]="homeproxy", enabled="1", main_node="n1", custom_config=os.getenv("MOCK_CUSTOM_CONFIG"), routing_mode="bypass_mainland_china", proxy_mode="redirect_tproxy" },
			control = { [".name"]="control", [".type"]="homeproxy", lan_proxy_mode="only_proxy" },
			subscription = { [".name"]="subscription", [".type"]="homeproxy" },
			infra = { [".name"]="infra", [".type"]="homeproxy", mixed_port="5330" },
			n1 = { [".name"]="n1", [".type"]="node", label="Node1", type="shadowsocks" },
		}
	}
	local cur = {}
	function cur:load() return true end
	function cur:get(c, s, o) local sec = db[c] and db[c][s]; if not sec then return nil end; if o ~= nil then return sec[o] end; return sec[".type"] end
	function cur:get_all(c, s) if s then return db[c] and db[c][s] end; return db[c] end
	function cur:foreach(c, t, fn)
		for _, s in pairs(db[c] or {}) do if s[".type"] == t then fn(s) end end
	end
	function cur:set(c, s, o, v)
		if os.getenv("MOCK_UCI_FAIL_SET") == "1" then return false end
		if db[c] and db[c][s] then db[c][s][o] = v; return true end
		return false
	end
	function cur:delete(c, s, o) if db[c] and db[c][s] then db[c][s][o] = nil end; return true end
	function cur:commit() return true end
	function cur:revert()
		local f = os.getenv("MOCK_REVERT_MARKER")
		if f then local h = io.open(f, "a"); if h then h:write("revert\n"); h:close() end end
		return true
	end
	return cur
end
return M
]]
	hp.writefile(web_tmp .. "/mocks/uci.lua", uci_mock_src)

	local runner_src = string.format([[
package.path = %q .. "/?.lua;" .. %q .. "/?.lua;" .. package.path
local hp = require("homeproxy")
hp.RUN_DIR = %q
hp.HP_DIR  = %q
if os.getenv("MOCK_LOCK_BUSY") == "1" then
	hp.with_lock = function() return false, "lock busy" end
end
-- Avoid invoking real /etc/init.d/homeproxy restart on host macOS
local orig_exec = os.execute
os.execute = function(cmd)
	if type(cmd) == "string" and cmd:find("init.d/homeproxy", 1, true) then return 0 end
	return orig_exec(cmd)
end
dofile(%q)
]], web_tmp .. "/mocks", LIB_DIR, web_tmp .. "/run", web_tmp, LIB_DIR .. "/web_api.lua")
	local runner_path = web_tmp .. "/run_web.lua"
	hp.writefile(runner_path, runner_src)

	local function call_api(opts)
		local env = {
			"QUERY_STRING=" .. hp.shellQuote(opts.qs or ""),
			"HP_LIB_DIR=" .. hp.shellQuote(LIB_DIR),
			"HP_RES_DIR=" .. hp.shellQuote(web_tmp .. "/res"),
		}
		if opts.host ~= false then env[#env + 1] = "HTTP_HOST=" .. hp.shellQuote(opts.host or "192.168.31.1:8910") end
		if opts.origin ~= false then env[#env + 1] = "HTTP_ORIGIN=" .. hp.shellQuote(opts.origin or "http://192.168.31.1:8910") end
		if opts.method ~= false then env[#env + 1] = "REQUEST_METHOD=" .. hp.shellQuote(opts.method or "GET") end
		if opts.ctype then env[#env + 1] = "CONTENT_TYPE=" .. hp.shellQuote(opts.ctype) end
		local body = opts.body or ""
		if opts.cl ~= false and (opts.body ~= nil or opts.method == "POST") then
			env[#env + 1] = "CONTENT_LENGTH=" .. tostring(#body)
		end
		for k, v in pairs(opts.extra_env or {}) do
			env[#env + 1] = k .. "=" .. hp.shellQuote(v)
		end
		local body_file = web_tmp .. "/req.body"
		hp.writefile(body_file, body)
		local cmd = table.concat(env, " ") .. " luajit " .. hp.shellQuote(runner_path) .. " < " .. hp.shellQuote(body_file)
		local h = io.popen(cmd)
		local raw = h:read("*a")
		h:close()
		local _, sep_end = raw:find("\r\n\r\n", 1, true)
		local payload = sep_end and raw:sub(sep_end + 1) or raw
		local ok, parsed = pcall(mock_json.decode, hp.trim(payload) or "")
		return ok and parsed or { _raw = payload }
	end

	-- #3: action=state MUST NOT self-match sh -c when no meow is running!
	local r_state = call_api({ qs = "action=state" })
	eq(r_state.ok, true, "web_api state ok=true")
	eq(r_state.running, false, "web_api state running=false when no meow process exists (no sh -c self-match)")

	-- #2a: with_uci_write on lock busy MUST NOT call uci:revert!
	local rev_marker = web_tmp .. "/revert.log"
	os.remove(rev_marker)
	local r_busy = call_api({
		qs = "action=set_main_node", method = "POST", ctype = "application/json",
		body = "n1",
		extra_env = { MOCK_LOCK_BUSY = "1", MOCK_REVERT_MARKER = rev_marker },
	})
	eq(r_busy.ok, false, "web_api set_main_node fails on lock busy")
	check(tostring(r_busy.error):find("lock busy", 1, true) ~= nil, "web_api surfaces lock busy error")
	eq(hp.readfile(rev_marker), nil, "web_api with_uci_write NEVER calls uci:revert when lock is busy")

	-- #11: uci:set failure surfaces error instead of ok=true
	local r_setfail = call_api({
		qs = "action=set_main_node", method = "POST", ctype = "application/json",
		body = "n1",
		extra_env = { MOCK_UCI_FAIL_SET = "1" },
	})
	eq(r_setfail.ok, false, "web_api uci:set failure returns ok=false")
	check(tostring(r_setfail.error):find("uci set failed", 1, true) ~= nil, "web_api surfaces uci set failed")

	-- custom_config awareness in web_api
	local r_cc_state = call_api({ qs = "action=state", extra_env = { MOCK_CUSTOM_CONFIG = "/data/custom.yaml" } })
	eq(r_cc_state.custom_config, "/data/custom.yaml", "web_api state exposes config.custom_config")
	local r_cc_set = call_api({
		qs = "action=set_main_node", method = "POST", ctype = "application/json",
		body = "n1",
		extra_env = { MOCK_CUSTOM_CONFIG = "/data/custom.yaml" },
	})
	eq(r_cc_set.ok, false, "web_api set_main_node rejects writes when custom_config is active")
	check(tostring(r_cc_set.error):find("custom_config", 1, true) ~= nil, "web_api set_main_node explains custom_config is active")
	local r_cc_sub = call_api({
		qs = "action=subscribe", method = "POST", ctype = "application/json",
		body = "",
		extra_env = { MOCK_CUSTOM_CONFIG = "/data/custom.yaml" },
	})
	eq(r_cc_sub.ok, false, "web_api subscribe rejects writes when custom_config is active")

	-- #12 + wide-CIDR overlap: set_proxy_ips
	local r_wide4 = call_api({
		qs = "action=set_proxy_ips", method = "POST", ctype = "application/json",
		body = "0.0.0.0/1\n",
	})
	eq(r_wide4.ok, false, "set_proxy_ips rejects wide IPv4 CIDR 0.0.0.0/1")
	local r_wide6 = call_api({
		qs = "action=set_proxy_ips", method = "POST", ctype = "application/json",
		body = "fc00::/6\n",
	})
	eq(r_wide6.ok, false, "set_proxy_ips rejects wide IPv6 CIDR fc00::/6")
	local r_v4emb_ok = call_api({
		qs = "action=set_proxy_ips", method = "POST", ctype = "application/json",
		body = "2001:67c::1.2.3.4\n",
	})
	eq(r_v4emb_ok.ok, true, "set_proxy_ips accepts global IPv4-embedded IPv6 2001:67c::1.2.3.4")
	local r_v4emb_bad = call_api({
		qs = "action=set_proxy_ips", method = "POST", ctype = "application/json",
		body = "::1.2.3.4\n",
	})
	eq(r_v4emb_bad.ok, false, "set_proxy_ips rejects reserved ::1.2.3.4")

	-- #19: validate_dns_server allows non-router RFC1918 upstream DNS, rejects loopback/link-local/bad brackets
	local r_dns_lan = call_api({
		qs = "action=set_dns", method = "POST", ctype = "application/json",
		body = "1.1.1.1\n192.168.99.53\n",
	})
	eq(r_dns_lan.ok, true, "set_dns allows non-router RFC1918 upstream DNS 192.168.99.53")
	local r_dns_lan_url = call_api({
		qs = "action=set_dns", method = "POST", ctype = "application/json",
		body = "udp://10.10.0.53:53\n223.5.5.5\n",
	})
	eq(r_dns_lan_url.ok, true, "set_dns allows udp://10.10.0.53:53")
	local r_dns_lo = call_api({
		qs = "action=set_dns", method = "POST", ctype = "application/json",
		body = "127.0.0.1\n223.5.5.5\n",
	})
	eq(r_dns_lo.ok, false, "set_dns still blocks loopback 127.0.0.1")
	local r_dns_brk = call_api({
		qs = "action=set_dns", method = "POST", ctype = "application/json",
		body = "udp://[8.8.8.8]:53\n223.5.5.5\n",
	})
	eq(r_dns_brk.ok, false, "set_dns rejects bracketed IPv4 [8.8.8.8]")
	local r_dns_v6bad = call_api({
		qs = "action=set_dns", method = "POST", ctype = "application/json",
		body = "udp://[2001:4860:4860::8888]53\n223.5.5.5\n",
	})
	eq(r_dns_v6bad.ok, false, "set_dns rejects missing colon before port [v6]53")

	-- SSRF check on set_subscription_urls
	local r_ssrf1 = call_api({
		qs = "action=set_subscription_urls", method = "POST", ctype = "application/json",
		body = "http://192.168.1.1/sub\n",
	})
	eq(r_ssrf1.ok, false, "set_subscription_urls blocks RFC1918 SSRF")
	local r_ssrf2 = call_api({
		qs = "action=set_subscription_urls", method = "POST", ctype = "application/json",
		body = "http://[fe80::1%25eth0]/sub\n",
	})
	eq(r_ssrf2.ok, false, "set_subscription_urls blocks fe80 %25 zone SSRF")

	-- Security gates: empty Host, missing REQUEST_METHOD, cross-origin
	local r_nohost = call_api({ qs = "action=state", host = "" })
	eq(r_nohost.ok, false, "web_api rejects empty HTTP_HOST")
	local r_nometh = call_api({ qs = "action=set_routing_mode", method = false, ctype = "application/json", body = "global" })
	eq(r_nometh.ok, false, "web_api write action fails closed when REQUEST_METHOD absent")
	local r_xorig = call_api({ qs = "action=state", origin = "http://evil.example" })
	eq(r_xorig.ok, false, "web_api rejects cross-origin Origin header")

	-- #4: verify no executable line in web_api.lua invokes `kill 0`
	local web_src = hp.readfile(LIB_DIR .. "/web_api.lua")
	local has_kill0 = false
	for line in web_src:gmatch("[^\r\n]+") do
		if not line:match("^%s*%-%-") and line:find("kill 0", 1, true) then
			has_kill0 = true
		end
	end
	check(not has_kill0, "web_api.lua never executes kill 0 (would kill uhttpd)")
end

os.execute("rm -rf " .. hp.shellQuote(TMP))
print(string.format("Lua regression suite: %d passed, %d failed", PASS, FAIL))
if FAIL > 0 then os.exit(1) end
