-- SPDX-License-Identifier: GPL-2.0-only
-- Minimal LAN NTP responder for firewall.sh's homeproxy_ntp arm.
-- LAN clients NTP to foreign servers whose UDP path is usually dead (GFW
-- drop or -- on Qualcomm ECM builds -- the UDP-TPROXY attach being stripped
-- on the bridge pass-up path). nat REDIRECT lands their query here instead
-- and we answer from the router's vendor-synced clock; conntrack rewrites
-- the reply source back to the queried server, so the client sees a normal
-- response. arg[1] = refid IPv4 (router LAN addr) when known.
local socket = require("socket")

local udp = assert(socket.udp())
udp:setoption("reuseaddr", true)
assert(udp:setsockname("*", 123))
udp:settimeout(nil) -- truly block in receivefrom; settimeout(0) is NON-blocking
-- (busy EAGAIN re-loop = ~100% CPU on the router core). nil = wait forever.

local EPOCH = 2208988800 -- NTP epoch offset (seconds 1900 -> 1970)
local MIN_VALID_UNIX = 1704067200 -- 2024-01-01T00:00:00Z; reject unsynced RTC-less boot clocks

-- refid: stratum>1 responders carry an IPv4 upstream reference; we have
-- none, so self-identify with the LAN address when one was passed in.
local ref = "INIT"
do
	local a, b, c, d = tostring(arg and arg[1] or ""):match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if a then ref = string.char(a % 256, b % 256, c % 256, d % 256) end
end

local function ntp_ts(t)
	local sec = math.floor(t)
	local frac = math.floor((t - sec) * 4294967296)
	if frac >= 4294967296 then frac = 4294967295 elseif frac < 0 then frac = 0 end
	local now = sec + EPOCH
	local hi = math.floor(now / 65536)
	local lo = now % 65536
	return string.char(
		math.floor(hi / 256) % 256, hi % 256,
		math.floor(lo / 256) % 256, lo % 256,
		math.floor(frac / 16777216) % 256, math.floor(frac / 65536) % 256,
		math.floor(frac / 256) % 256, frac % 256)
end

while true do
	local pkt, ip, port = udp:receivefrom()
	if not pkt then
		-- Fatal socket error (not a timeout): exit so supervisor backs off and restarts
		-- instead of spinning 100% CPU in a tight error loop.
		if ip ~= "timeout" then os.exit(1) end
	elseif #pkt >= 48 and pkt:byte(1) % 8 == 3 then
		-- Only answer valid NTPv1-v4 client-mode (3) requests once the router's
		-- own clock is synced; drop while unsynced so no client (even naive SNTP)
		-- is ever poisoned with a 1970/firmware-build timestamp.
		local vn = math.floor(pkt:byte(1) / 8) % 8
		local now = socket.gettime()
		if vn >= 1 and vn <= 4 and now >= MIN_VALID_UNIX then
			local ts = ntp_ts(now)
			local rep = string.char(vn * 8 + 4, 3, pkt:byte(3), 0xEC)
				.. "\0\0\0\0" .. "\0\0\0\32"
				.. ref
				.. ts .. pkt:sub(41, 48) .. ts .. ts
			pcall(udp.sendto, udp, rep, ip, port)
		end
	end
end
