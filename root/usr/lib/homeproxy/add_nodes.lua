#!/usr/bin/lua
-- SPDX-License-Identifier: GPL-2.0-only
-- HomeProxy manual node importer. Reads share links (ss/vmess/vless/trojan/
-- hysteria2/anytls/socks/http) or SIP008 JSON from argv or stdin, parses them
-- via subscription_parser.lua, runs the shared meow legality precheck
-- (spec-meow-migration-A §4.4/§9.1) and upserts UCI "node" sections into
-- /etc/config/homeproxy. Rejected links never reach UCI; the JSON response
-- carries their reasons.
--
-- Output: one JSON line
--   {"ok":true,"added":[labels],"skipped":[lines],
--    "rejected":[{"input":line,"reason":str,"kind":str,"type":str}]}

package.path = (os.getenv("HP_LUAPATH") or "/usr/lib/homeproxy") .. "/?.lua;" .. package.path

local hp        = require("homeproxy")
local sharelink = require("subscription_parser")
local uci       = require("uci").cursor(os.getenv("HP_CONFDIR") or "/etc/config")

local CFG = "homeproxy"
local UCINODE = "node"

-- Encode an array safely as JSON `[]` even when empty (luci.json encodes empty
-- Lua tables as `{}` and hp.encode_json strips empty tables completely).
local function json_arr(t)
	if not t or #t == 0 then return "[]" end
	return hp.encode_json_raw(t)
end

local function emit_result(ok, added, skipped, rejected, err)
	local parts = { '"ok":' .. (ok and "true" or "false") }
	if err then
		parts[#parts + 1] = '"error":' .. hp.encode_json_raw(tostring(err))
	end
	parts[#parts + 1] = '"added":' .. json_arr(added)
	parts[#parts + 1] = '"skipped":' .. json_arr(skipped)
	parts[#parts + 1] = '"rejected":' .. json_arr(rejected)
	io.write("{" .. table.concat(parts, ",") .. "}\n")
	io.flush()
end

local lock_dir = hp.RUN_DIR .. "/uci-write.lock.d"
hp.mkdir_p(hp.RUN_DIR)

if not hp.acquire_lock(lock_dir, 15, 120) then
	emit_result(false, {}, {}, {}, "another update is in progress")
	os.exit(3)
end

local added, skipped, rejected = {}, {}, {}
local ok_run, run_err = pcall(function()
	uci:load(CFG)
	local parser_opts = {
		log = function() end,
		features = hp.detect_meow_features(false),
		packet_encoding = uci:get(CFG, "subscription", "packet_encoding") or "xudp",
	}
	local allow_insecure = hp.uci_true(uci:get(CFG, "subscription", "allow_insecure"))

	local input
	if arg and arg[1] then
		input = table.concat(arg, "\n")
	else
		input = io.read("*a") or ""
	end

	-- Support SIP008 JSON (full document, server array, or single object),
	-- base64-encoded link list, or plain line-delimited share links.
	local entries = sharelink.parse_sip008_body(hp, input)
	if not entries then
		local decoded = sharelink.decode_subscription_body(hp, input)
		entries = {}
		for line in (decoded or ""):gmatch("[^\r\n]+") do
			line = hp.trim(line)
			if line ~= "" then entries[#entries + 1] = line end
		end
	end

	for _, entry in ipairs(entries) do
		local display = (type(entry) == "table")
			and tostring(entry.remarks or ((entry.server or "?") .. ":" .. tostring(entry.server_port or "?")))
			or tostring(entry)
		local pok, cfg, reason, kind, hint = pcall(sharelink.parse_uri, hp, parser_opts, entry)
		if not pok then
			reason, kind, hint = "parser error: " .. tostring(cfg), "malformed", nil
			cfg = nil
		end
		if cfg and not hp.isEmpty(cfg) then
			local label = cfg.label
			if hp.isEmpty(label) then
				label = tostring(cfg.address) .. ":" .. tostring(cfg.port)
				cfg.label = label
			end
			if cfg.tls == "1" and allow_insecure then
				cfg.tls_insecure = "1"
			end
			local name = hp.md5(label)
			local old = uci:get_all(CFG, name)
			if old and old[".type"] ~= UCINODE then
				skipped[#skipped + 1] = display
			else
				if old then
					for k in pairs(old) do
						if k:sub(1, 1) ~= "." then uci:delete(CFG, name, k) end
					end
				end
				uci:set(CFG, name, UCINODE)
				for k, v in pairs(cfg) do
					uci:set(CFG, name, k, v)
				end
				added[#added + 1] = label
			end
		else
			skipped[#skipped + 1] = display
			if reason then
				rejected[#rejected + 1] = {
					input = display, reason = tostring(reason),
					kind = kind or "malformed",
					type = hint or "unknown",
				}
			end
		end
	end

	if #added > 0 then
		if not uci:commit(CFG) then error("uci commit failed") end
	end
end)

if not ok_run then
	pcall(function() uci:revert(CFG) end)
end
hp.release_lock(lock_dir)

if not ok_run then
	emit_result(false, {}, skipped, rejected, run_err)
	os.exit(1)
end

emit_result(true, added, skipped, rejected)
