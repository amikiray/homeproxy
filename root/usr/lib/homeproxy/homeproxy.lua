-- SPDX-License-Identifier: GPL-2.0-only
-- HomeProxy helper library (Lua port of the ucode `homeproxy` module).
-- Designed for OpenWrt/MiWiFi devices without ucode: pure Lua 5.1 +
-- luci.json + the uci Lua binding (md5 delegates to busybox md5sum).

local _M = {}

_M.HP_DIR  = "/etc/homeproxy"
_M.RUN_DIR = "/var/run/homeproxy"

-- Resolve our own PID from /proc/self/stat (Linux/OpenWrt); fallback to
-- address-salted pseudo-PID on non-Linux hosts (e.g. macOS unit tests).
local _cached_pid
function _M.getpid()
	if _cached_pid then return _cached_pid end
	local f = io.open("/proc/self/stat", "r")
	if f then
		local line = f:read("*l")
		f:close()
		local p = line and tonumber(line:match("^(%d+)"))
		if p and p > 0 then
			_cached_pid = p
			return _cached_pid
		end
	end
	local addr = tonumber(tostring({}):match("0x(%x+)"), 16) or 1
	_cached_pid = (addr % 90000) + 10000
	return _cached_pid
end

-- Seed math.random with time + PID + table address so concurrent processes
-- started within the same second do not collide on temp file names.
do
	local addr = tonumber(tostring({}):match("0x(%x+)"), 16) or 0
	math.randomseed(os.time() + _M.getpid() * 997 + (addr % 65536))
end

local _tmp_seq = 0
local function next_tmp_suffix()
	_tmp_seq = _tmp_seq + 1
	return tostring(_M.getpid()) .. "." .. tostring(_tmp_seq) .. "." .. tostring(math.random(100000, 999999))
end

-- ---------------------------------------------------------------------------
-- Filesystem helpers
-- ---------------------------------------------------------------------------
function _M.readfile(path)
	local f = io.open(path, "rb")
	if not f then return nil end
	local s = f:read("*a")
	f:close()
	return s
end

function _M.writefile(path, content)
	local f = io.open(path, "wb")
	if not f then return false end
	local ok = f:write(content or "")
	if not ok then f:close(); return false end
	ok = f:close()
	if not ok then return false end
	return true
end

function _M.appendfile(path, content)
	local f = io.open(path, "ab")
	if not f then return false end
	local ok = f:write(content or "")
	if not ok then f:close(); return false end
	ok = f:close()
	if not ok then return false end
	return true
end

function _M.atomic_write(path, content)
	local tmp = path .. ".tmp." .. next_tmp_suffix()
	if _M.writefile(tmp, content) and os.rename(tmp, path) then
		return true
	end
	os.remove(tmp)
	return false
end

function _M.mkdir_p(path)
	os.execute(string.format("mkdir -p %s", _M.shellQuote(path)))
end

-- ---------------------------------------------------------------------------
-- String / numeric helpers
-- ---------------------------------------------------------------------------
function _M.trim(s)
	if type(s) ~= "string" then return nil end
	return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

function _M.isEmpty(res)
	if res == nil or res == false then return true end
	if res == "nil" then return true end
	if res == "" then return true end
	if type(res) == "table" then return next(res) == nil end
	return false
end

function _M.shellQuote(s)
	s = tostring(s or "")
	return "'" .. s:gsub("'", "'\\''") .. "'"
end

function _M.strToBool(str)
	return _M.uci_true(str) or nil
end

function _M.strToInt(str)
	if _M.isEmpty(str) then return nil end
	local n = tonumber(tostring(str))
	-- Reject floats, NaN, and +/-inf (which would emit invalid JSON `inf`).
	if not n or n ~= n or n == math.huge or n == -math.huge or n ~= math.floor(n) then
		return nil
	end
	return n
end

-- Normalize "60"/"60s"/"2m"/"1h"/"1d" to integer seconds; meow wants u64.
function _M.secs(v)
	if _M.isEmpty(v) then return nil end
	if type(v) == "number" then
		if v ~= v or v == math.huge or v == -math.huge or v < 0 then return nil end
		return math.floor(v)
	end
	local n, unit = tostring(v):match("^%s*(%d+)%s*([smhd]?)%s*$")
	if not n then return nil end
	n = tonumber(n)
	if unit == "m" then n = n * 60
	elseif unit == "h" then n = n * 3600
	elseif unit == "d" then n = n * 86400 end
	return n
end

function _M.split(s, pat)
	if not s then return {} end
	pat = pat or "%s"
	local t = {}
	local first = 1
	local a, b = s:find(pat, first)
	while a do
		t[#t + 1] = s:sub(first, a - 1)
		first = b + 1
		a, b = s:find(pat, first)
	end
	t[#t + 1] = s:sub(first)
	return t
end

-- ---------------------------------------------------------------------------
-- Validation (replaces /sbin/validate_data which may be absent on MiWiFi)
-- ---------------------------------------------------------------------------
local function is_ip4(s)
	if type(s) ~= "string" then return false end
	local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return false end
	for _, v in ipairs({ a, b, c, d }) do
		local n = tonumber(v)
		if not n or n < 0 or n > 255 then return false end
	end
	return true
end

local function is_ip6(s)
	if type(s) ~= "string" or s == "" then return false end
	if s:find("[^0-9a-fA-F:.]") then return false end
	if s:sub(1, 1) == ":" and s:sub(2, 2) ~= ":" then return false end
	if s:sub(-1, -1) == ":" and s:sub(-2, -2) ~= ":" then return false end
	if s:find(":::", 1, true) then return false end
	local _, doubles = s:gsub("::", "")
	if doubles > 1 then return false end
	local seen_double = doubles > 0
	local groups = 0
	-- IPv4-embedded tail ("::ffff:192.0.2.1"): a dotted-quad is only valid
	-- as the last group and counts as two 16-bit groups.
	if s:find(".", 1, true) then
		local v4 = s:match(":(%d+%.%d+%.%d+%.%d+)$")
		if not v4 or not is_ip4(v4) then return false end
		s = s:sub(1, #s - #v4 - 1)
		-- No dots may remain in earlier groups (rejects "1.2::192.0.2.1").
		if s:find(".", 1, true) then return false end
		groups = 2
	end
	for part in s:gmatch("[^:]+") do
		if #part > 4 or not part:match("^[0-9a-fA-F]+$") then return false end
		groups = groups + 1
	end
	if (seen_double and groups > 7) or (not seen_double and groups ~= 8) then return false end
	return true
end

local function is_hostname(s)
	if type(s) ~= "string" or s == "" or #s > 253 then return false end
	if s:sub(1, 1) == "." or s:sub(-1) == "." or s:find("..", 1, true) then
		return false
	end
	if not s:match("%.") then
		if #s > 63 then return false end
		return s:match("^[a-zA-Z0-9_][a-zA-Z0-9_%-]*[a-zA-Z0-9_]$") ~= nil
			or s:match("^[a-zA-Z0-9_]$") ~= nil
	end
	for label in s:gmatch("[^.]+") do
		if #label == 0 or #label > 63 then return false end
		if not label:match("^[a-zA-Z0-9_][a-zA-Z0-9_%-]*[a-zA-Z0-9_]$") then
			if not label:match("^[a-zA-Z0-9_]$") then return false end
		end
	end
	return s:match("[^0-9%.]") ~= nil
end

function _M.validation(datatype, data)
	if not datatype or data == nil or data == "" then return nil end
	if datatype == "ip4addr" then return is_ip4(data)
	elseif datatype == "ip6addr" then return is_ip6(data)
	elseif datatype == "ipaddr"  then return is_ip4(data) or is_ip6(data)
	elseif datatype == "hostname" then return is_hostname(data)
	elseif datatype == "port" then
		if type(data) ~= "string" and type(data) ~= "number" then return false end
		local s = tostring(data)
		if not s:match("^%d+$") then return false end
		local n = tonumber(s)
		return n ~= nil and n > 0 and n < 65536
	end
	return true
end

-- Bracket a bare IPv6 literal for URL use while preserving any #tag or ?query tail.
function _M.bracket_v6(s)
	if type(s) ~= "string" then return s end
	local base, tail = s:match("^([^#%?]+)(.*)$")
	if not base or base:match("^%[") then return s end
	if select(2, base:gsub(":", "")) >= 2 then
		return "[" .. base .. "]" .. tail
	end
	return s
end

-- Discover first valid non-loopback WAN DNS IP from resolv.conf or network.wan.dns.
function _M.get_wan_dns(uci)
	local function valid_ns(ns)
		if type(ns) ~= "string" or ns == "" then return nil end
		ns = _M.trim(ns)
		if not ns or ns == "" then return nil end
		if ns:match("^127%.") or ns == "::1" or ns == "0.0.0.0" or ns == "::" then
			return nil
		end
		return _M.validation("ipaddr", ns) and ns or nil
	end
	for _, p in ipairs({ "/tmp/resolv.conf.auto", "/tmp/resolv.conf.d/resolv.conf.auto",
		"/tmp/resolv.conf" }) do
		local f = io.open(p, "r")
		if f then
			for line in f:lines() do
				local raw = line:match("^%s*nameserver%s+(%S+)")
				local ns = raw and valid_ns(raw) or nil
				if ns then f:close(); return ns end
			end
			f:close()
		end
	end
	if uci then
		local uci_dns = uci:get("network", "wan", "dns")
		if type(uci_dns) ~= "table" then uci_dns = uci_dns and { uci_dns } or {} end
		for _, item in ipairs(uci_dns) do
			for tok in tostring(item):gmatch("%S+") do
				local ns = valid_ns(tok)
				if ns then return ns end
			end
		end
	end
	return nil
end

-- Shared RAM hardening knobs (meow-oomfix spec U2) for client & server generators.
function _M.read_ram_knobs(uci, cfg_name)
	local cfg = cfg_name or "homeproxy"
	local max_conn = _M.strToInt(uci:get(cfg, "infra", "max_connections")) or 192
	if max_conn < 0 then max_conn = 192 elseif max_conn > 1024 then max_conn = 1024 end
	local tcp_idle = _M.secs(uci:get(cfg, "infra", "tcp_idle_timeout")) or 1800
	if tcp_idle > 86400 then tcp_idle = 86400 end
	local raw_ka = uci:get(cfg, "infra", "tcp_keepalive")
	local tcp_ka = (raw_ka == nil or raw_ka == "") and true or _M.uci_true(raw_ka)
	return max_conn, tcp_idle, tcp_ka
end

-- Lua dual of shell bool_on() / init.d config_get_bool truth table.
local UCI_TRUE_WORDS = { ["1"] = true, yes = true, on = true, ["true"] = true, enabled = true }
function _M.uci_true(v)
	return UCI_TRUE_WORDS[tostring(v)] == true
end

-- ---------------------------------------------------------------------------
-- Base64 (pure Lua, standard + URL-safe input)
-- ---------------------------------------------------------------------------
local b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
local b64idx = {}
for i = 1, #b64 do b64idx[b64:sub(i, i):byte()] = i - 1 end

function _M.decodeBase64Str(str)
	if _M.isEmpty(str) then return nil end
	str = _M.trim(str):gsub("_", "/"):gsub("-", "+")
	local pad = #str % 4
	if pad > 0 then str = str .. string.rep("=", 4 - pad) end
	local out, val, bits = {}, 0, 0
	for i = 1, #str do
		local c = str:byte(i)
		if c == 61 then break end -- '='
		local v = b64idx[c]
		if v then
			val = val * 64 + v
			bits = bits + 6
			if bits >= 8 then
				bits = bits - 8
				local byte = math.floor(val / 2^bits) % 256
				if math.tointeger then byte = math.tointeger(byte) end
				out[#out + 1] = string.char(byte)
				val = val % 2^bits
			end
		end
	end
	return table.concat(out)
end

-- ---------------------------------------------------------------------------
-- md5 (shell out to busybox md5sum; cached per process)
-- ---------------------------------------------------------------------------
local md5_cache = {}
function _M.md5(s)
	if s == nil then return nil end
	s = tostring(s)
	if md5_cache[s] then return md5_cache[s] end
	local h = io.popen("printf %s " .. _M.shellQuote(s) .. " | md5sum 2>/dev/null")
	local line = h and h:read("*l") or nil
	if h then h:close() end
	local r = line and line:match("^([^%s]+)") or nil
	r = _M.trim(r)
	if r then md5_cache[s] = r end
	return r
end

-- ---------------------------------------------------------------------------
-- URL decoding & URL parser
-- ---------------------------------------------------------------------------
function _M.urldecode(s)
	if not s then return nil end
	s = s:gsub("+", " ")
	s = s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
	return s
end

-- Percent-decode without turning '+' into space (safe for tokens, paths, keys).
function _M.urldecode_component(s)
	if not s then return nil end
	return (s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))
end

function _M.parseURL(url)
	if type(url) ~= "string" then return nil end
	local services = { http = "80", https = "443" }
	local o = { href = url }

	-- fragment (strip even an empty trailing '#')
	url = url:gsub("#(.*)$", function(v)
		if v ~= "" then o.hash = v end
		return ""
	end)
	-- scheme
	url = url:gsub("^([%w][%w%+%.%-]*):", function(v) o.protocol = v; return "" end)
	-- query (strip even an empty trailing '?'; preserve '+' in values)
	url = url:gsub("%?(.*)$", function(v)
		if v ~= "" then
			o.search = v
			o.searchParams = {}
			for k, val in v:gmatch("([^&=]+)=?([^&]*)") do
				o.searchParams[_M.urldecode_component(k)] = _M.urldecode_component(val)
			end
		end
		return ""
	end)
	-- authority
	url = url:gsub("^//([^/]*)", function(v)
		-- Split at the LAST '@' so passwords containing '@' survive.
		local ui, rest = v:match("^(.*)@([^@]*)$")
		if ui then
			if ui ~= "" then o.userinfo = ui end
			v = rest
		end
		v = v:gsub(":(%d+)$", function(p)
			local host_part = v:sub(1, #v - #p - 1)
			if host_part:find("[", 1, true) or not host_part:find(":", 1, true) then
				o.port = p
				return ""
			end
			return ":" .. p
		end)
		local bare = v:gsub("[%[%]]", "")
		if _M.validation("ip4addr", v) or _M.validation("hostname", v) then
			o.hostname = v
		elseif _M.validation("ip6addr", bare) then
			o.hostname = bare
		end
		return ""
	end)

	o.pathname = (url ~= "" and url) or "/"
	if not o.protocol or not o.hostname then return nil end

	if o.userinfo then
		o.raw_userinfo = o.userinfo
		local u, p = o.userinfo:match("^([^:]*):(.*)$")
		if u then
			o.username = u
			o.password = (p ~= "") and p or nil
		else
			o.username = o.userinfo
		end
		o.userinfo = nil
	end

	if o.port and not _M.validation("port", o.port) then return nil end
	if not o.port then o.port = services[o.protocol] end
	local host_disp = o.hostname:find(":", 1, true) and ("[" .. o.hostname .. "]") or o.hostname
	o.host = host_disp .. (o.port and (":" .. o.port) or "")
	o.origin = o.protocol .. "://" .. o.host
	return o
end

-- ---------------------------------------------------------------------------
-- JSON: luci.json preferred; luci.jsonc fallback.
-- ---------------------------------------------------------------------------
local json
do
	local ok, mod = pcall(require, "luci.json")
	if not ok or type(mod) ~= "table" then
		local ok2, jc = pcall(require, "luci.jsonc")
		if ok2 and type(jc) == "table" then
			json = {
				encode = function(t) return jc.stringify(t) end,
				decode = function(s) return jc.parse(s) end,
			}
		end
	else
		json = mod
	end
end
if not json then
	error("no JSON module available (need luci.json or luci.jsonc)")
end

local function clean(res)
	local t = type(res)
	if t == "table" then
		local out = {}
		local isarray = true
		local n = 0
		for k in pairs(res) do
			if type(k) ~= "number" then isarray = false end
			n = n + 1
		end
		if n == 0 then return nil end
		if isarray then
			for i = 1, n do
				if res[i] == nil then isarray = false; break end
			end
		end
		if isarray then
			for i = 1, n do
				local v = clean(res[i])
				if v ~= nil then out[#out + 1] = v end
			end
			if #out == 0 then return nil end
			return out
		else
			for k, v in pairs(res) do
				v = clean(v)
				if v ~= nil then out[k] = v end
			end
			if next(out) == nil then return nil end
			return out
		end
	elseif res == nil or res == "" then
		return nil
	else
		return res
	end
end

function _M.encode_json(t)
	return json.encode(clean(t) or {}) .. "\n"
end

function _M.encode_json_raw(t)
	return json.encode(t)
end

function _M.decode_json(s)
	return json.decode(s)
end

-- Merge quarantine entries into unsupported-nodes.json partitioned by keep_fn.
-- keep_fn(entry) returns true for records belonging to OTHER writers.
function _M.flush_unsupported(path, own_records, keep_fn)
	local existing = {}
	local raw = _M.readfile(path)
	if not _M.isEmpty(raw) then
		local ok, j = pcall(_M.decode_json, raw)
		if ok and type(j) == "table" then existing = j end
	end
	local seen, merged = {}, {}
	local function add_entry(e)
		if type(e) ~= "table" then return end
		local k = tostring(e.name) .. "|" .. tostring(e.type) .. "|" .. tostring(e.reason)
		if not seen[k] then
			merged[#merged + 1] = e
			seen[k] = true
		end
	end
	for _, e in ipairs(existing) do
		if type(e) == "table" and keep_fn(e) then add_entry(e) end
	end
	for _, e in ipairs(own_records or {}) do
		add_entry(e)
	end
	if #merged == 0 then
		os.remove(path)
		return true
	end
	return _M.atomic_write(path, _M.encode_json(merged))
end

-- ---------------------------------------------------------------------------
-- Shared mkdir-based lock (same protocol as common.sh: inode-before-pid,
-- reject pid=0, unlink pid before rmdir in all stale paths, verify owner).
-- ---------------------------------------------------------------------------
local function stat_ino(path)
	local q = _M.shellQuote(path)
	local h = io.popen("stat -c %i " .. q .. " 2>/dev/null || stat -f %i " .. q .. " 2>/dev/null")
	if not h then return nil end
	local s = h:read("*l"); h:close()
	return s and s:match("^%d+$") or nil
end

local function stat_mtime(path)
	local q = _M.shellQuote(path)
	local h = io.popen("stat -c %Y " .. q .. " 2>/dev/null || stat -f %m " .. q .. " 2>/dev/null")
	if not h then return 0 end
	local s = h:read("*l"); h:close()
	return tonumber(s and s:match("^%d+")) or 0
end

local function pid_alive(pid)
	if not pid or pid <= 0 then return false end
	local rc = os.execute("kill -0 " .. tostring(pid) .. " 2>/dev/null")
	return rc == 0 or rc == true
end

function _M.acquire_lock(lockdir, timeout_secs, stale_secs)
	timeout_secs = timeout_secs or 15
	stale_secs = stale_secs or 120
	local parent = lockdir:match("^(.*)/[^/]+$")
	if parent and parent ~= "" then _M.mkdir_p(parent) end
	local q = _M.shellQuote(lockdir)
	local my_pid = tostring(_M.getpid())
	local reclaims = 0
	local i = 0
	while true do
		local rc = os.execute("mkdir " .. q .. " 2>/dev/null")
		if rc == 0 or rc == true then
			if not _M.writefile(lockdir .. "/pid", my_pid .. "\n") then
				os.remove(lockdir .. "/pid")
				os.execute("rmdir " .. q .. " 2>/dev/null")
				return false
			end
			return true
		end
		-- Capture inode FIRST so any concurrent recreate invalidates our check.
		local ino = stat_ino(lockdir)
		local raw_p = _M.readfile(lockdir .. "/pid")
		local pid = raw_p and tonumber(raw_p:match("^%s*(%d+)%s*$")) or nil
		if pid and pid <= 0 then pid = nil end
		local stale = false
		if pid then
			if not pid_alive(pid) then stale = true end
		else
			local mt = stat_mtime(lockdir)
			if ino and mt > 0 and (os.time() - mt) > stale_secs then
				stale = true
			end
		end
		if stale and ino and reclaims < 2 then
			if stat_ino(lockdir) == ino then
				os.remove(lockdir .. "/pid")
				local rrc = os.execute("rmdir " .. q .. " 2>/dev/null")
				if rrc == 0 or rrc == true then
					reclaims = reclaims + 1
					-- Retry mkdir immediately after reclaiming stale lock.
					local mrc = os.execute("mkdir " .. q .. " 2>/dev/null")
					if mrc == 0 or mrc == true then
						if not _M.writefile(lockdir .. "/pid", my_pid .. "\n") then
							os.remove(lockdir .. "/pid")
							os.execute("rmdir " .. q .. " 2>/dev/null")
							return false
						end
						return true
					end
				end
			end
		end
		if i >= timeout_secs then return false end
		i = i + 1
		os.execute("sleep 1")
	end
end

function _M.release_lock(lockdir)
	local raw_p = _M.readfile(lockdir .. "/pid")
	local pid = raw_p and raw_p:match("^%s*(%d+)%s*$") or nil
	if pid == tostring(_M.getpid()) then
		os.remove(lockdir .. "/pid")
		os.execute("rmdir " .. _M.shellQuote(lockdir) .. " 2>/dev/null")
	end
end

function _M.with_lock(lockdir, fn, timeout_secs, stale_secs)
	if not _M.acquire_lock(lockdir, timeout_secs, stale_secs) then
		return false, "lock busy"
	end
	local ok, r1, r2 = pcall(fn)
	_M.release_lock(lockdir)
	if not ok then return false, r1 end
	return true, r1, r2
end

-- ---------------------------------------------------------------------------
-- Command execution / logging / HTTP fetch
-- ---------------------------------------------------------------------------
function _M.getTime()
	return os.date("%Y-%m-%d %H:%M:%S")
end

function _M.executeCommand(...)
	local args = { ... }
	local cmd = table.concat(args, " ")
	local out, err = "", ""
	local sfx = next_tmp_suffix()
	local tmp_o = "/tmp/.hp_out_" .. sfx
	local tmp_e = "/tmp/.hp_err_" .. sfx
	local code = os.execute(cmd .. " >" .. tmp_o .. " 2>" .. tmp_e)
	local fo = io.open(tmp_o, "rb"); if fo then out = fo:read("*a") or ""; fo:close() end
	local fe = io.open(tmp_e, "rb"); if fe then err = fe:read("*a") or ""; fe:close() end
	os.remove(tmp_o); os.remove(tmp_e)
	return { command = cmd, stdout = out, stderr = err, exitcode = code }
end

local function have_cmd(bin)
	local rc = os.execute("command -v " .. bin .. " >/dev/null 2>&1")
	return rc == 0 or rc == true
end

-- HTTP(S) fetch with size cap and protocol restriction.
-- opts (optional table): { proxy = "http://127.0.0.1:5330", max_time = 20, max_size = 16777216 }
function _M.wGET(url, ua, opts)
	if not url or type(url) ~= "string" then return nil end
	opts = opts or {}
	ua = ua or "Wget/1.21 (HomeProxy, like v2rayN)"
	local qua = _M.shellQuote(ua)
	local qurl = _M.shellQuote(url)
	local max_time = tonumber(opts.max_time) or 20
	local max_size = tonumber(opts.max_size) or 16777216
	local proxy = opts.proxy

	local function try(cmd)
		local r = _M.executeCommand(cmd)
		if (r.exitcode == 0 or r.exitcode == true) and not _M.isEmpty(r.stdout) then
			return _M.trim(r.stdout)
		end
		return nil
	end

	-- Prefer curl once (supports TLS, size cap, protocol restriction, proxy).
	-- Never retry the exact same curl twice on failure.
	if have_cmd("curl") then
		local pflag = proxy and (" -x " .. _M.shellQuote(proxy)) or ""
		return try(string.format(
			"curl -fsSL --proto =http,https --proto-redir =http,https --max-redirs 5 -m %d --max-filesize %d%s -A %s %s",
			max_time, max_size, pflag, qua, qurl))
	end
	if have_cmd("wget") then
		local penv = proxy and ("http_proxy=" .. _M.shellQuote(proxy) .. " https_proxy=" .. _M.shellQuote(proxy) .. " ") or ""
		return try(string.format("%swget -qO- -U %s -T %d %s", penv, qua, max_time, qurl))
	end
	return nil
end

-- ---------------------------------------------------------------------------
-- SSRF guard (shared by update_subscriptions.lua & web_api.lua)
-- ---------------------------------------------------------------------------
local function v4_octet(s)
	local hx = s:match("^0[xX](%x+)$")
	if hx then return tonumber(hx, 16) end
	local oc = s:match("^0(%d+)$")
	if oc then return tonumber(oc, 8) end
	if s:match("^%d+$") then return tonumber(s, 10) end
	return nil
end

local function ipv4_from_host(h)
	if h:sub(1, 7) == "::ffff:" then
		local rest = h:sub(8)
		local hi, lo = rest:match("^(%x+):(%x+)$")
		if hi then
			local hi_n, lo_n = tonumber(hi, 16), tonumber(lo, 16)
			if not (hi_n and lo_n and hi_n <= 0xFFFF and lo_n <= 0xFFFF) then return nil end
			local n = hi_n * 65536 + lo_n
			return math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256,
				math.floor(n / 256) % 256, n % 256
		end
		if rest:find(":", 1, true) then return nil end
		h = rest
	end
	local raw = {}
	for part in h:gmatch("[^%.]+") do raw[#raw + 1] = part end
	if #raw < 1 or #raw > 4 or table.concat(raw, ".") ~= h then return nil end
	local n, nparts = 0, #raw
	for i = 1, nparts do
		local v = v4_octet(raw[i])
		if not v then return nil end
		if i < nparts then
			if v > 255 then return nil end
			n = n * 256 + v
		else
			local wide = 2 ^ ((5 - nparts) * 8)
			if v >= wide then return nil end
			n = n * wide + v
		end
	end
	return math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256,
		math.floor(n / 256) % 256, n % 256
end

function _M.is_private_ip4_octets(o1, o2, o3, o4)
	if not o1 then return false end
	return o1 == 0 or o1 == 10 or o1 == 127 or o1 >= 224
		or (o1 == 169 and o2 == 254)
		or (o1 == 172 and o2 >= 16 and o2 <= 31)
		or (o1 == 192 and (o2 == 168
			or (o2 == 0 and (o3 == 0 or o3 == 2))
			or (o2 == 88 and o3 == 99)
			or (o2 == 31 and o3 == 196)
			or (o2 == 52 and o3 == 193)
			or (o2 == 175 and o3 == 48)))
		or (o1 == 100 and o2 >= 64 and o2 <= 127)
		or (o1 == 198 and (o2 == 18 or o2 == 19 or (o2 == 51 and o3 == 100)))
		or (o1 == 203 and o2 == 0 and o3 == 113)
end

local own_ip_set
local function is_own_ip_addr(ip)
	if not own_ip_set then
		own_ip_set = {}
		local h = io.popen("ip -o addr show 2>/dev/null")
		if h then
			for l in h:lines() do
				local a = l:match("inet6?%s+(%S+)")
				if a then
					a = a:gsub("/.*$", ""):gsub("%%.*$", ""):lower()
					own_ip_set[a] = true
					own_ip_set[a:gsub("0*(%x+)", "%1")] = true
				end
			end
			h:close()
		end
	end
	return own_ip_set[tostring(ip)] == true
end

function _M.is_local_host(h, allow_rfc1918)
	if type(h) ~= "string" or h == "" then return false end
	-- Strip brackets, IPv6 zone-index (%eth0 / %25eth0), trailing dot, lowercase.
	h = h:gsub("^%[(.*)%]$", "%1"):gsub("%%.*$", ""):gsub("%.$", ""):lower()
	if h == "" then return false end
	local hn = h:gsub("0*(%x+)", "%1")
	if h == "localhost" or h:match("%.localhost$") then
		return true
	end
	if is_own_ip_addr(h) or is_own_ip_addr(hn) then
		return true
	end
	if h:find(":", 1, true) then
		local g0 = tonumber(hn:match("^(%x+)") or "", 16)
		if hn:match("^[0:]*:1$") or hn:match("^[0:]*$")
			or (g0 and ((g0 >= 0xfe80 and g0 <= 0xfeff)
				or (g0 >= 0xfc00 and g0 <= 0xfdff)
				or g0 >= 0xff00)) then
			return true
		end
	end
	local o1, o2, o3, o4
	if h:find(":", 1, true) then
		local g7, g8 = hn:match("^[0:]*:ffff:(%x+):(%x+)$")
		if not g7 then g7, g8 = hn:match("^[0:]*:(%x+):(%x+)$") end
		if not g7 then g7, g8 = hn:match("^64:ff9b:[0:]*:(%x+):(%x+)$") end
		if g7 then
			local x, y = tonumber(g7, 16), tonumber(g8, 16)
			if x and y and x <= 65535 and y <= 65535 then
				o1, o2 = math.floor(x / 256) % 256, x % 256
				o3, o4 = math.floor(y / 256) % 256, y % 256
			end
		else
			local head = hn:match("^(.-):%d+%.[%d%.]*$")
			if head then
				local hz = head:gsub("ffff$", "")
				if hz ~= head then
					if hz:match("^[0:]*$") then
						o1, o2, o3, o4 = ipv4_from_host(h:match(":([%d]+%.[%d%.]*)$") or "")
					end
				elseif head:match("^[0:]+$") or head:match("^64:ff9b:[0:]*$") then
					o1, o2, o3, o4 = ipv4_from_host(h:match(":([%d]+%.[%d%.]*)$") or "")
				end
			end
		end
	end
	if not o1 then o1, o2, o3, o4 = ipv4_from_host(h) end
	if o1 and is_own_ip_addr(o1 .. "." .. o2 .. "." .. o3 .. "." .. o4) then
		return true
	end
	if o1 then
		if allow_rfc1918 then
			-- Upstream DNS may live on an RFC1918 LAN/modem IP (e.g. 192.168.1.1);
			-- still block loopback, unspecified, link-local, and multicast.
			if o1 == 0 or o1 == 127 or o1 >= 224 or (o1 == 169 and o2 == 254) then
				return true
			end
		elseif _M.is_private_ip4_octets(o1, o2, o3, o4) then
			return true
		end
	end
	return false
end

function _M.is_local_url(url)
	local u = _M.parseURL(url)
	local h = u and u.hostname or nil
	if not h then
		local auth = tostring(url):match("^%a[%w+.-]*://([^?#/]*)")
		if auth then
			auth = auth:match("^.*@(.*)$") or auth
			h = auth:match("^%[(.-)%]") or auth:match("^([^:]*)")
		end
	end
	return _M.is_local_host(h)
end

-- Redirect-safe HTTP(S) fetch: validates every 3xx redirect hop against
-- is_local_url() and scheme whitelist so remote 302s cannot pivot to loopback/LAN.
function _M.fetch_safe(url, ua, opts)
	if not url or type(url) ~= "string" then return nil end
	if _M.is_local_url(url) then return nil end
	opts = opts or {}
	if not have_cmd("curl") then
		-- Fallback when curl is unavailable (standard OpenWrt wget).
		return _M.wGET(url, ua, opts)
	end
	ua = ua or "Wget/1.21 (HomeProxy, like v2rayN)"
	local qua = _M.shellQuote(ua)
	local max_time = tonumber(opts.max_time) or 20
	local max_size = tonumber(opts.max_size) or 16777216
	local pflag = opts.proxy and (" -x " .. _M.shellQuote(opts.proxy)) or ""
	local cur = url
	for _ = 1, 6 do
		if not cur:match("^[hH][tT][tT][pP][sS]?://") or _M.is_local_url(cur) then
			return nil
		end
		local sfx = next_tmp_suffix()
		local hdr_f = "/tmp/.hp_hdr_" .. sfx
		local body_f = "/tmp/.hp_body_" .. sfx
		local cmd = string.format(
			"curl -sS --proto =http,https -m %d --max-filesize %d%s -A %s -D %s -o %s -w '%%{http_code}' %s",
			max_time, max_size, pflag, qua, _M.shellQuote(hdr_f), _M.shellQuote(body_f), _M.shellQuote(cur))
		local r = _M.executeCommand(cmd)
		local hdrs = _M.readfile(hdr_f) or ""
		local body = _M.readfile(body_f) or ""
		os.remove(hdr_f); os.remove(body_f)
		if not (r.exitcode == 0 or r.exitcode == true) then return nil end
		local code = tonumber(_M.trim(r.stdout) or "") or 0
		if code >= 200 and code < 300 then
			return not _M.isEmpty(body) and _M.trim(body) or nil
		end
		if code == 301 or code == 302 or code == 303 or code == 307 or code == 308 then
			local loc
			for line in hdrs:gmatch("[^\r\n]+") do
				local l = line:match("^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]%s*:%s*(.-)%s*$")
				if l and l ~= "" then loc = l end
			end
			if not loc then return nil end
			loc = loc:gsub("#.*$", "")
			if loc:match("^//") then
				local sch = cur:match("^([hH][tT][tT][pP][sS]?):") or "https"
				cur = sch .. ":" .. loc
			elseif loc:match("^/") then
				local orig = cur:match("^([hH][tT][tT][pP][sS]?://[^/?#]+)")
				if not orig then return nil end
				cur = orig .. loc
			elseif loc:match("^[hH][tT][tT][pP][sS]?://") then
				cur = loc
			else
				local base = cur:match("^([hH][tT][tT][pP][sS]?://[^?#]*/)") or (cur:match("^([hH][tT][tT][pP][sS]?://[^/?#]+)") .. "/")
				cur = base .. loc
			end
		else
			return nil
		end
	end
	return nil
end

-- ---------------------------------------------------------------------------
-- meow binary resolution & feature detection (shared by update_subscriptions
-- and add_nodes)
-- ---------------------------------------------------------------------------
_M.MEOW_FEATURE_KEYS = {
	"with_quic", "with_utls", "with_hysteria", "with_ss_listener",
	"with_ss", "with_trojan", "with_vmess", "with_snell", "with_anytls",
}

local MEOW_PROBES = {
	{ key = "with_quic",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"q","type":"hysteria2","server":"127.0.0.1","port":443,"password":"p","sni":"n"}]}' },
	{ key = "with_utls",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"u","type":"vless","server":"127.0.0.1","port":443,"uuid":"00000000-0000-0000-0000-000000000000","tls":true,"servername":"n","client-fingerprint":"chrome"}]}' },
	{ key = "with_ss_listener",
	  yaml = '{"mode":"rule","strict":true,"listeners":[{"name":"s","type":"shadowsocks","listen":"127.0.0.1","port":18388,"cipher":"aes-128-gcm","password":"p"}]}' },
	{ key = "with_ss",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"x","type":"ss","server":"127.0.0.1","port":443,"cipher":"aes-128-gcm","password":"p"}]}' },
	{ key = "with_trojan",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"x","type":"trojan","server":"127.0.0.1","port":443,"password":"p","sni":"n"}]}' },
	{ key = "with_vmess",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"x","type":"vmess","server":"127.0.0.1","port":443,"uuid":"00000000-0000-0000-0000-000000000000","alterId":0,"cipher":"auto"}]}' },
	{ key = "with_snell",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"x","type":"snell","server":"127.0.0.1","port":443,"psk":"p","version":3}]}' },
	{ key = "with_anytls",
	  yaml = '{"mode":"rule","strict":true,"proxies":[{"name":"x","type":"anytls","server":"127.0.0.1","port":443,"password":"p","sni":"n"}]}' },
}

function _M.meow_bin()
	for _, var in ipairs({ "HP_MEOW_BIN", "HP_MEOW" }) do
		local p = os.getenv(var)
		if p and p ~= "" then
			local f = io.open(p, "rb")
			if f then f:close(); return p end
		end
	end
	local f = io.popen("command -v meow 2>/dev/null")
	if f then
		local v = _M.trim(f:read("*a") or "")
		f:close()
		if v and v ~= "" then return v end
	end
	for _, cand in ipairs({ "/usr/bin/meow", "/data/other_vol/bin/meow" }) do
		local g = io.open(cand, "rb")
		if g then g:close(); return cand end
	end
	return "/usr/bin/meow"
end

function _M.meow_signature(bin)
	local q = _M.shellQuote(bin)
	local p = io.popen(q .. " --version 2>/dev/null")
	local version = p and _M.trim(p:read("*a") or "") or ""
	if p then p:close() end
	-- Follow symlinks (-L) so replacing a symlinked meow target invalidates cache.
	local h = io.popen("stat -L -c %Y " .. q .. " 2>/dev/null || stat -L -f %m " .. q .. " 2>/dev/null")
	local mtime = h and _M.trim(h:read("*a") or "") or ""
	if h then h:close() end
	if version == "" then return nil end
	return _M.md5(bin .. "\n" .. version .. "\n" .. (mtime ~= "" and mtime or "0"))
end

function _M.detect_meow_features(probe_if_missing, log_fn)
	local bin = _M.meow_bin()
	local sig = _M.meow_signature(bin)
	local cache_path = _M.RUN_DIR .. "/meow-features.json"
	if sig then
		local raw = _M.readfile(cache_path)
		if not _M.isEmpty(raw) then
			local ok, data = pcall(_M.decode_json, raw)
			if ok and type(data) == "table" and data.signature == sig and type(data.features) == "table" then
				local complete = true
				for _, k in ipairs(_M.MEOW_FEATURE_KEYS) do
					if type(data.features[k]) ~= "boolean" then complete = false; break end
				end
				if complete then
					if log_fn then log_fn("Using cached meow feature detection.") end
					return data.features
				end
			end
		end
	end
	if not probe_if_missing then
		return {
			with_quic = true, with_utls = true, with_hysteria = false,
			with_ss_listener = true, with_ss = true, with_trojan = true,
			with_vmess = true, with_snell = true, with_anytls = true,
		}
	end
	local feat = {}
	for _, k in ipairs(_M.MEOW_FEATURE_KEYS) do feat[k] = false end
	feat.with_hysteria = false
	for _, probe in ipairs(MEOW_PROBES) do
		local tmp = "/tmp/.hp_probe_" .. next_tmp_suffix() .. ".yaml"
		if _M.writefile(tmp, probe.yaml .. "\n") then
			local rc = os.execute(_M.shellQuote(bin) .. " -t -f " .. _M.shellQuote(tmp) .. " >/dev/null 2>&1")
			if rc == 0 or rc == true then feat[probe.key] = true end
		end
		os.remove(tmp)
	end
	if sig then
		_M.mkdir_p(_M.RUN_DIR)
		_M.atomic_write(cache_path, _M.encode_json({ signature = sig, features = feat }))
	elseif log_fn then
		log_fn("meow binary unresponsive; feature cache skipped.")
	end
	if log_fn then
		log_fn(string.format("meow features: quic=%s utls=%s ss_listener=%s ss=%s trojan=%s vmess=%s snell=%s anytls=%s",
			tostring(feat.with_quic), tostring(feat.with_utls), tostring(feat.with_ss_listener),
			tostring(feat.with_ss), tostring(feat.with_trojan), tostring(feat.with_vmess),
			tostring(feat.with_snell), tostring(feat.with_anytls)))
	end
	return feat
end

local _log_dir_created = false
function _M.log(msg, tag)
	if not _log_dir_created then
		_M.mkdir_p(_M.RUN_DIR)
		_log_dir_created = true
	end
	_M.appendfile(_M.RUN_DIR .. "/homeproxy.log",
		string.format("%s [%s] %s\n", _M.getTime(), tag or "DAEMON", msg))
end

return _M
