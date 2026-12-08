-- SPDX-License-Identifier: GPL-2.0-only
-- dot-resolve.lua <domains-file> — resolve transit node domains over DoH
-- (RFC 8484 wire-format POST /dns-query) and print "domain ip" lines on stdout.
-- Configure endpoints via SUB_DOH="host1:port1,host2:port2" (defaults to public
-- Cloudflare/Google DoH). Lua 5.1 + luasocket + luasec only (no bitops).

local socket = require "socket"
local ssl = require "ssl"

local EP_DEFAULT = "1.1.1.1:443,8.8.8.8:443"
local TIMEOUT = 4       -- seconds; covers connect, handshake, send, each receive
local MAX_STRIKES = 2   -- endpoint skipped after this many transport/HTTP failures

local TLS_PARAMS = {
	mode = "client",
	protocol = "tlsv1_2",
	options = "all",
	verify = "none", -- encrypted channel only; cert CN may not match raw IP literals
}

local function parse_endpoints(s)
	local eps = {}
	for item in s:gmatch("[^,]+") do
		item = item:match("^%s*(.-)%s*$")
		if item ~= "" then
			local host, port = item:match("^(.-):(%d+)$")
			eps[#eps + 1] = { host = host or item, port = tonumber(port) or 443 }
		end
	end
	return eps
end

-- Wire-format query: fixed id 0, flags rd=1, qd=1, QTYPE A, QCLASS IN.
local function build_query(name)
	local q = string.char(0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for label in name:gmatch("[^.]+") do
		q = q .. string.char(#label) .. label
	end
	return q .. string.char(0, 0, 1, 0, 1)
end

-- off is 0-based; returns 0-based offset right after the compressed/raw name.
local function skip_name(msg, off)
	local steps = 0
	while steps < 128 do
		steps = steps + 1
		local l = msg:byte(off + 1)
		if l == nil then return nil end
		if l == 0 then return off + 1 end
		if l >= 192 then return off + 2 end
		off = off + l + 1
	end
	return nil
end

-- First IN A record in the answer section; nil on error rc / short / absent.
local function parse_answer(msg)
	if #msg < 12 then return nil end
	if msg:byte(4) % 16 ~= 0 then return nil end
	local qd = msg:byte(5) * 256 + msg:byte(6)
	local an = msg:byte(7) * 256 + msg:byte(8)
	local off = 12
	for _ = 1, qd do
		off = skip_name(msg, off)
		if off == nil or off + 4 > #msg then return nil end
		off = off + 4
	end
	for _ = 1, an do
		off = skip_name(msg, off)
		if off == nil or off + 10 > #msg then return nil end
		local rtype  = msg:byte(off + 1) * 256 + msg:byte(off + 2)
		local rclass = msg:byte(off + 3) * 256 + msg:byte(off + 4)
		local rdlen  = msg:byte(off + 9) * 256 + msg:byte(off + 10)
		off = off + 10
		if off + rdlen > #msg then return nil end
		if rtype == 1 and rclass == 1 and rdlen == 4 then
			return table.concat({ msg:byte(off + 1, off + 4) }, ".")
		end
		off = off + rdlen
	end
	return nil
end

local function decode_chunked(body)
	local out, pos, len = {}, 1, #body
	while pos <= len do
		local crlf = body:find("\r\n", pos, true)
		if not crlf then break end
		local sz_hex = body:sub(pos, crlf - 1):match("^%s*(%x+)")
		local sz = sz_hex and tonumber(sz_hex, 16) or nil
		if not sz then return nil end
		pos = crlf + 2
		if sz == 0 then break end
		if pos + sz - 1 > len then return nil end
		out[#out + 1] = body:sub(pos, pos + sz - 1)
		pos = pos + sz + 2
	end
	return table.concat(out)
end

-- Read HTTP response; stop early once Content-Length is satisfied.
local function recv_all(conn)
	local chunks, total = {}, 0
	local hpos, clen, is_chunked = nil, nil, false
	local err
	while true do
		local data, rerr, part = conn:receive(4096)
		err = rerr
		local got = data or part
		if got and #got > 0 then
			chunks[#chunks + 1] = got
			total = total + #got
			if not hpos then
				local joined = table.concat(chunks)
				local p = joined:find("\r\n\r\n", 1, true)
				if p then
					hpos = p + 3
					local hdr = joined:sub(1, p)
					clen = tonumber(hdr:match("[Cc]ontent%-[Ll]ength:%s*(%d+)"))
					is_chunked = hdr:lower():find("transfer%-encoding:%s*chunked") ~= nil
				end
			end
			if hpos and clen and total - hpos >= clen then break end
			if hpos and is_chunked then
				local joined = table.concat(chunks)
				if joined:find("\r\n0\r\n\r\n", hpos, true) or joined:sub(hpos + 1, hpos + 5) == "0\r\n\r\n" then
					break
				end
			end
		end
		if err then break end
	end
	return table.concat(chunks), err
end

-- Returns ip or nil,kind; kind "transport" feeds the endpoint circuit breaker,
-- "proto" (HTTP 200 with unusable/NXDOMAIN DNS payload) does not.
local function query(name, host, port)
	local sock = socket.tcp()
	if not sock then return nil, "transport" end
	sock:settimeout(TIMEOUT)
	if not sock:connect(host, port) then
		sock:close()
		return nil, "transport"
	end
	local conn = ssl.wrap(sock, TLS_PARAMS)
	if not conn then
		sock:close()
		return nil, "transport"
	end
	pcall(function() conn:settimeout(TIMEOUT) end)
	if not conn:dohandshake() then
		conn:close()
		return nil, "transport"
	end
	local body = build_query(name)
	local head = string.format(
		"POST /dns-query HTTP/1.1\r\nHost: %s:%d\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		host, port, #body)
	if not conn:send(head .. body) then
		conn:close()
		return nil, "transport"
	end
	local raw, rerr = recv_all(conn)
	conn:close()
	local p = raw:find("\r\n\r\n", 1, true)
	if not p then
		return nil, (rerr == "timeout" or rerr == "closed") and "transport" or "proto"
	end
	local hdr = raw:sub(1, p)
	local status = tonumber(hdr:match("^HTTP/%d%.%d%s+(%d%d%d)"))
	if status ~= 200 then
		-- 5xx/4xx/missing status indicates broken or rejecting DoH endpoint -> trip breaker.
		return nil, "transport"
	end
	local resp = raw:sub(p + 4)
	if hdr:lower():find("transfer%-encoding:%s*chunked") then
		resp = decode_chunked(resp)
		if not resp then return nil, "transport" end
	end
	local ip = parse_answer(resp)
	if ip then return ip end
	return nil, "proto"
end

local function resolve(name, eps, strikes)
	for _, ep in ipairs(eps) do
		local key = ep.host .. ":" .. ep.port
		if (strikes[key] or 0) < MAX_STRIKES then
			local ip, kind = query(name, ep.host, ep.port)
			if ip then return ip end
			if kind == "transport" then
				strikes[key] = (strikes[key] or 0) + 1
			end
		end
	end
	return nil
end

local file = arg and arg[1]
if not file then
	io.stderr:write("usage: lua dot-resolve.lua <domains-file>\n")
	os.exit(2)
end
local fh = io.open(file, "r")
if not fh then
	io.stderr:write("dot-resolve: cannot open ", file, "\n")
	os.exit(2)
end
fh:close()

local eps = parse_endpoints(os.getenv("SUB_DOH") or EP_DEFAULT)
if #eps == 0 then
	io.stderr:write("dot-resolve: no usable endpoints\n")
	os.exit(2)
end

local strikes = {}
for line in io.lines(file) do
	local name = line:match("^%s*(.-)%s*$")
	if name ~= "" then
		local ip = resolve(name, eps, strikes)
		if ip then
			io.stdout:write(name, " ", ip, "\n")
		else
			io.stderr:write("dot-resolve: all endpoints failed for ", name, "\n")
		end
	end
end
