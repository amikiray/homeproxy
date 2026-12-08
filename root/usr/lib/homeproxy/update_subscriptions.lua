#!/usr/bin/lua
-- SPDX-License-Identifier: GPL-2.0-only
-- HomeProxy subscription updater (Lua port of update_subscriptions.uc).
-- Fetches subscription URLs, parses common share-link schemes (ss, vmess,
-- vless, trojan, hysteria2, http(s), socks, anytls) and SIP008, then writes
-- nodes to /etc/config/homeproxy. Protocol parsing and the meow legality
-- precheck (spec-meow-migration-A §4.4/§9.1) are delegated to
-- subscription_parser.lua; nodes it rejects never reach UCI -- they are
-- logged with a reason, counted, and merged into unsupported-nodes.json.
-- Requires: lua, uci binding, luci.json, md5sum, wget/curl.

package.path = (os.getenv("HP_LUAPATH") or "/usr/lib/homeproxy") .. "/?.lua;" .. package.path

local hp        = require("homeproxy")
local sharelink = require("subscription_parser")
local uci       = require("uci").cursor(os.getenv("HP_CONFDIR") or "/etc/config")

local CFG = "homeproxy"

local UCIMAIN = "config"
local UCINODE = "node"
local UCISUB  = "subscription"

local function isEmpty(v) return hp.isEmpty(v) end
local function push(t, v) t[#t + 1] = v end
local function log(msg) hp.log(msg, "SUBSCRIBE") end

-- Decoupled lock hierarchy:
--   1. subscribe.lock.d serializes concurrent subscription runs across
--      feature probing, service stop, and multi-URL network fetches without
--      blocking CLI/Web UCI writes during 20-40s network I/O.
--   2. uci-write.lock.d is held ONLY during the millisecond-level
--      uci:load -> diff -> commit window at the end.
local sub_lock = hp.RUN_DIR .. "/subscribe.lock.d"
local uci_lock = hp.RUN_DIR .. "/uci-write.lock.d"

hp.mkdir_p(hp.RUN_DIR)
if not hp.acquire_lock(sub_lock, 15, 300) then
	os.exit(3)
end

local via_proxy = false

local dropped_records, dropped_kinds = {}, {}

-- Credential-safe identifier for a rejected link or SIP008 entry.
local function link_hint(line, hint)
	if type(line) == "table" then
		local lbl = (type(line.remarks) == "string" and line.remarks ~= "") and line.remarks or nil
		if lbl then return lbl end
		local srv = (type(line.server) == "string" and line.server ~= "") and line.server or nil
		if srv then
			return srv .. (line.server_port and (":" .. tostring(line.server_port)) or "")
		end
		return hint or "sip008"
	end
	if type(line) == "string" then
		local scheme = line:match("^(%w[%w+.-]*)://")
		local auth = line:match("^%w[%w+.-]*://([^?#/]*)")
		if auth then
			local hostport = auth:match("^.*@(.*)$")
			if not hostport and not auth:match("^[A-Za-z0-9%+%/_%-]+=?=?$") then
				hostport = auth
			end
			if hostport then
				if #hostport > 80 then hostport = hostport:sub(1, 80) .. "..." end
				if hostport ~= "" then return hostport end
			end
			return scheme or hint or "?"
		end
	end
	return hint or "?"
end

local function url_host(url)
	local u = hp.parseURL(url)
	return u and u.hostname or "(invalid URL)"
end

local function record_drop(name, typ, reason, kind)
	kind = kind or "malformed"
	dropped_kinds[kind] = (dropped_kinds[kind] or 0) + 1
	dropped_records[#dropped_records + 1] = {
		name = name, type = typ or "unknown", reason = reason or "unparseable",
		source = "subscription",
	}
end

local function dropped_summary()
	local n, parts = 0, {}
	for k, c in pairs(dropped_kinds) do parts[#parts + 1] = k .. "=" .. c; n = n + c end
	if n == 0 then return nil end
	table.sort(parts)
	return n, table.concat(parts, ", ")
end

local function prune_node_list_opt(sec, opt, val)
	if val == nil then return 0, false end
	local list = (type(val) == "table") and val or { val }
	local kept, changed = {}, false
	for _, v in ipairs(list) do
		local s = uci:get_all(CFG, v)
		if s and s[".type"] == UCINODE then
			kept[#kept + 1] = v
		else
			changed = true
			log("Node " .. tostring(v) .. " is gone, removing from " .. sec .. "." .. opt .. ".")
		end
	end
	if changed then
		if #kept > 0 then uci:set(CFG, sec, opt, kept) else uci:delete(CFG, sec, opt) end
	end
	return #kept, changed
end

local function main()
	-- Read-only snapshot of subscription settings before network I/O.
	uci:load(CFG)
	local allow_insecure   = hp.uci_true(uci:get(CFG, UCISUB, "allow_insecure"))
	local filter_mode      = uci:get(CFG, UCISUB, "filter_nodes") or "disabled"
	local filter_keywords  = uci:get(CFG, UCISUB, "filter_keywords") or {}
	local packet_encoding  = uci:get(CFG, UCISUB, "packet_encoding") or "xudp"
	local subscription_urls = uci:get(CFG, UCISUB, "subscription_url") or {}
	local user_agent       = uci:get(CFG, UCISUB, "user_agent")
	via_proxy              = hp.uci_true(uci:get(CFG, UCISUB, "update_via_proxy"))
	local mixed_port       = hp.strToInt(uci:get(CFG, "infra", "mixed_port")) or 5330

	if type(subscription_urls) ~= "table" then subscription_urls = { subscription_urls } end
	if type(filter_keywords) ~= "table" then filter_keywords = { filter_keywords } end

	if #subscription_urls == 0 then
		log("No subscription URL configured.")
		return
	end

	-- Feature detection (fail-closed all-false if probing crashes).
	local sf_ok, sf = pcall(hp.detect_meow_features, true, log)
	local meow_features = (sf_ok and sf) or (function()
		local f = {}
		for _, k in ipairs(hp.MEOW_FEATURE_KEYS) do f[k] = false end
		return f
	end)()

	local parser_opts = { features = meow_features, packet_encoding = packet_encoding, log = log }
	local fetch_opts = via_proxy and { proxy = "http://127.0.0.1:" .. tostring(mixed_port) } or nil

	if not via_proxy then
		log("Stopping service before subscription update.")
		os.execute("/etc/init.d/homeproxy stop >/dev/null 2>&1")
	end

	local node_cache, node_result, seen_groups = {}, {}, {}

	for _, configured_url in ipairs(subscription_urls) do
		configured_url = hp.trim(configured_url)
		if isEmpty(configured_url) then
			-- skip blank entries
		elseif not configured_url:match("^https?://") and not configured_url:match("^sip008://") then
			log("Skipping invalid URL: " .. url_host(configured_url))
		elseif hp.is_local_url(configured_url) then
			log("Skipping loopback/link-local URL (SSRF guard): " .. url_host(configured_url))
		else
			local url = configured_url:gsub("#.*$", "")
			local groupHash = hp.md5(url)
			if seen_groups[groupHash] then
				log("Skipping duplicate subscription URL: " .. url_host(url))
			else
				seen_groups[groupHash] = true
				node_cache[groupHash] = {}
				local seen_conf = {}
				local group_nodes = {}

				local fetch_url = url
				if fetch_url:match("^sip008://") then
					fetch_url = fetch_url:gsub("^sip008://", "https://")
				end

				local res = hp.fetch_safe(fetch_url, user_agent, fetch_opts)
				if isEmpty(res) then
					log("Failed to fetch: " .. url_host(fetch_url))
				else
					local nodes = sharelink.parse_sip008_body(hp, res)
					if not nodes then
						res = sharelink.decode_subscription_body(hp, res)
						nodes = hp.split(res, "[\r\n]+")
					end

					local count, dropped = 0, 0
					for _, n in ipairs(nodes) do
						if not isEmpty(n) then
							local pok, cfg, reason, kind, hint = pcall(sharelink.parse_uri, hp, parser_opts, n)
							if not pok then
								log("Node parse error (skipped): " .. tostring(cfg))
								record_drop(link_hint(n, nil), "unknown",
									"parser error: " .. tostring(cfg), "malformed")
								dropped = dropped + 1
								cfg = nil
							elseif isEmpty(cfg) then
								if reason then
									log(string.format("Skipping node %s: %s", link_hint(n, hint), reason))
									record_drop(link_hint(n, hint), hint, reason, kind)
									dropped = dropped + 1
								end
							end
							if not isEmpty(cfg) then
								local lbl = cfg.label
								if sharelink.filter_check(hp, lbl, filter_mode, filter_keywords) then
									log("Skipping filtered node: " .. tostring(lbl))
								else
									cfg.label = nil
									-- In-process config dedup key without shelling out to md5sum.
									local confKey = hp.encode_json(cfg)
									cfg.label = lbl
									local nameHash = lbl and hp.md5(groupHash .. "|" .. lbl) or nil
									if seen_conf[confKey] or (nameHash and node_cache[groupHash][nameHash]) then
										log("Skipping duplicate node: " .. tostring(lbl))
									else
										if cfg.tls == "1" and allow_insecure then
											cfg.tls_insecure = "1"
										end
										if cfg.type == "vless" or cfg.type == "vmess" then
											cfg.packet_encoding = packet_encoding
										end
										cfg.grouphash = groupHash
										cfg._nameHash = nameHash
										push(group_nodes, cfg)
										seen_conf[confKey] = true
										if nameHash then node_cache[groupHash][nameHash] = cfg end
										count = count + 1
									end
								end
							end
						end
					end
					if count == 0 then
						log("No valid node found in " .. url_host(url))
					else
						log(string.format("Fetched %s of %s nodes from %s%s.", count, #nodes, url_host(url),
							dropped > 0 and string.format(" (%s dropped by meow precheck)", dropped) or ""))
					end
					if count > 0 then push(node_result, group_nodes) end
				end
			end
		end
	end

	local dn, dparts = dropped_summary()
	if dn then
		log(string.format("Subscription precheck dropped %s node(s): %s.", dn, dparts))
	end
	hp.flush_unsupported(hp.RUN_DIR .. "/unsupported-nodes.json", dropped_records,
		function(e) return e.source ~= "subscription" end)

	if isEmpty(node_result) or #node_result == 0 then
		log("Failed to update subscriptions: no valid node found.")
		if not via_proxy then
			log("Starting service...")
			os.execute("/etc/init.d/homeproxy start >/dev/null 2>&1")
		end
		return false
	end

	-- Acquire the shared UCI writer lock ONLY for the reload -> diff -> commit window.
	local added, removed, need_restart = 0, 0, false
	local uok, uerr = hp.with_lock(uci_lock, function()
		local inner_ok, inner_err = pcall(function()
		uci:load(CFG)
		local routing_mode = uci:get(CFG, UCIMAIN, "routing_mode") or "bypass_mainland_china"
		local main_node, main_udp_node
		if routing_mode ~= "custom" then
			main_node = uci:get(CFG, UCIMAIN, "main_node") or "nil"
			main_udp_node = uci:get(CFG, UCIMAIN, "main_udp_node") or "nil"
		end

		local nodes_changed = false
		local to_delete = {}
		uci:foreach(CFG, UCINODE, function(cfg)
			if not cfg.grouphash then return end -- user-created node
			local gh = cfg.grouphash
			if node_cache[gh] and next(node_cache[gh]) == nil then
				return
			elseif not node_cache[gh] or not node_cache[gh][cfg[".name"]] then
				to_delete[#to_delete + 1] = cfg[".name"]
				log("Removing node: " .. tostring(cfg.label))
			else
				local newcfg = node_cache[gh][cfg[".name"]]
				for k, v in pairs(newcfg) do
					if k:sub(1, 1) ~= "." and k ~= "isExisting" and k ~= "_nameHash" then
						local old = cfg[k]
						local same
						if type(old) == "table" and type(v) == "table" and #old == #v then
							same = true
							for i = 1, #v do if tostring(old[i]) ~= tostring(v[i]) then same = false; break end end
						else
							same = tostring(old) == tostring(v)
						end
						if not same then nodes_changed = true end
						uci:set(CFG, cfg[".name"], k, v)
					end
				end
				for k in pairs(cfg) do
					if k:sub(1, 1) ~= "." and newcfg[k] == nil then
						nodes_changed = true
						uci:delete(CFG, cfg[".name"], k)
					end
				end
				newcfg.isExisting = true
			end
		end)
		for _, sname in ipairs(to_delete) do
			uci:delete(CFG, sname)
			removed = removed + 1
		end

		for _, nodes in ipairs(node_result) do
			for _, node in ipairs(nodes) do
				if not node.isExisting then
					local nameHash = node._nameHash or hp.md5(node.grouphash .. "|" .. tostring(node.label))
					uci:set(CFG, nameHash, "node")
					for k, v in pairs(node) do
						if k ~= "isExisting" and k ~= "_nameHash" then uci:set(CFG, nameHash, k, v) end
					end
					added = added + 1
					log("Adding node: " .. tostring(node.label))
				end
			end
		end

		-- Clean dangling references on custom routing_node sections; preserve
		-- BOTH "urltest" and "selector" pseudo values, and prune both member lists.
		uci:foreach(CFG, "routing_node", function(s)
			local n = s.node
			if not isEmpty(n) and n ~= "urltest" and n ~= "selector" then
				local sec = uci:get_all(CFG, n)
				if not sec or sec[".type"] ~= UCINODE then
					uci:delete(CFG, s[".name"], "node")
					nodes_changed = true
					log("routing_node " .. tostring(s[".name"]) .. " referenced removed node " .. tostring(n) .. " -- cleared.")
				end
			end
			local _, ch1 = prune_node_list_opt(s[".name"], "urltest_nodes", s.urltest_nodes)
			local _, ch2 = prune_node_list_opt(s[".name"], "selector_nodes", s.selector_nodes)
			if ch1 or ch2 then nodes_changed = true end
		end)

		need_restart = (not via_proxy) or added > 0 or removed > 0 or nodes_changed
		local ut_n, ut_changed = prune_node_list_opt(UCIMAIN, "main_urltest_nodes", uci:get(CFG, UCIMAIN, "main_urltest_nodes"))
		local utu_n, utu_changed = prune_node_list_opt(UCIMAIN, "main_udp_urltest_nodes", uci:get(CFG, UCIMAIN, "main_udp_urltest_nodes"))
		if ut_changed or utu_changed then need_restart = true end

		if not isEmpty(main_node) then
			local first
			uci:foreach(CFG, UCINODE, function(s) first = s[".name"]; return false end)
			if first then
				local function is_node(name)
					local sec = uci:get_all(CFG, name)
					return sec ~= nil and sec[".type"] == UCINODE
				end
				if main_node == "urltest" then
					if ut_n == 0 then
						uci:set(CFG, UCIMAIN, "main_node", first)
						need_restart = true
						log("Main node is gone, switching to the first node.")
					end
				elseif not is_node(main_node) then
					uci:set(CFG, UCIMAIN, "main_node", first)
					need_restart = true
					log("Main node is gone, switching to the first node.")
				end
				if not isEmpty(main_udp_node) and main_udp_node ~= "same" then
					if main_udp_node == "urltest" then
						if utu_n == 0 then
							uci:set(CFG, UCIMAIN, "main_udp_node", first)
							need_restart = true
							log("Main UDP node is gone, switching to the first node.")
						end
					elseif not is_node(main_udp_node) then
						uci:set(CFG, UCIMAIN, "main_udp_node", first)
						need_restart = true
						log("Main UDP node is gone, switching to the first node.")
					end
				end
			else
				uci:set(CFG, UCIMAIN, "main_node", "nil")
				uci:set(CFG, UCIMAIN, "main_udp_node", "nil")
				need_restart = true
				log("No available node, disable tproxy.")
			end
		end

		if not uci:commit(CFG) then
			error("uci:commit failed — filesystem may be read-only or full")
		end
		end)
		if not inner_ok then
			-- Revert ONLY while uci_lock is held so we never wipe another writer's staged deltas.
			pcall(function() uci:revert(CFG) end)
			error(inner_err, 0)
		end
	end, 15, 120)

	if not uok then
		error(uerr)
	end

	if need_restart then
		log("Restarting service...")
		os.execute("/etc/init.d/homeproxy restart >/dev/null 2>&1")
	end
	log(string.format("%s nodes added, %s removed. Successfully updated subscriptions.", added, removed))
end

local ok, res = pcall(main)
hp.release_lock(sub_lock)
if not ok then
	log("[FATAL ERROR] " .. tostring(res))
	if not via_proxy then
		os.execute("/etc/init.d/homeproxy stop >/dev/null 2>&1")
		os.execute("/etc/init.d/homeproxy start >/dev/null 2>&1")
	else
		os.execute("/etc/init.d/homeproxy restart >/dev/null 2>&1")
	end
	os.exit(1)
end
if res == false then
	os.exit(1)
end
