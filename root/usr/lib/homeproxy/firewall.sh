#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# HomeProxy firewall glue for legacy iptables (fw3) routers without nftables/fw4.
# Usage: firewall.sh {start|stop|restart|reload|rebuild-cn}
# Builds ipsets + iptables/ip6tables rules to steer LAN traffic into meow
# (TCP redirect, IPv4-only UDP tproxy, DNS hijack) honoring routing_mode and
# LAN control. meow owns NO firewall state (every listener is firewall:false);
# router-self egress is NOT intercepted (no OUTPUT hooks -- meow cannot mark
# proxy-adapter sockets, so OUTPUT capture risks an unbreakable loop), and no
# TUN arm exists anymore.

set -u

# Drop every fd inherited from the caller (e.g. the hp-restore lockfile):
# a lingering child (e.g. the NTP responder supervisor) must never hold
# them past our exit -- that wedged hp-restore for days (2026-11).
# BusyBox-ash only: ash relocates its hidden script-input fd when exec'd
# closed, so the sweep cannot truncate this script; on dash/bash it would.
# ''|*[!0-9]* also skips a literal unmatched glob (no /proc -> no `exec *`).
for _fd in /proc/self/fd/*; do case "${_fd##*/}" in ''|*[!0-9]*|0|1|2) ;; *) eval "command exec ${_fd##*/}>&-" 2>/dev/null ;; esac; done

_hp_self=$(CDPATH= cd "$(dirname "$0")" 2>/dev/null && pwd -P)
for _hp_c in "$_hp_self/common.sh" /data/other_vol/homeproxy/lib/common.sh /usr/lib/homeproxy/common.sh; do
	[ -f "$_hp_c" ] && { . "$_hp_c"; break; }
done
command -v hp_lock_acquire >/dev/null 2>&1 || { echo "homeproxy: fatal: common.sh not found" >&2; exit 1; }
hp_load_env "$_hp_self"
unset _hp_self _hp_c

CFG=homeproxy
HP_DIR="${HP_DIR:-/etc/homeproxy}"
RES_DIR="${HP_RES_DIR:-$HP_DIR/resources}"
RUN_DIR="${HP_RUN_DIR:-/var/run/homeproxy}"

uci_get() { uci -q get "$CFG.$1" 2>/dev/null; }

cmd=${1:-}
case "$cmd" in
	start|stop|restart|reload|rebuild-cn) ;;
	*) echo "usage: $0 {start|stop|restart|reload|rebuild-cn}" >&2; exit 2 ;;
esac

# Serialize all firewall mutations (init.d start/stop vs fw3 hotplug reload vs
# watchdog). Uses a mkdir lock so no FD can leak into the NTP supervisor.
FW_LOCK="$RUN_DIR/firewall.lock.d"
if ! hp_lock_acquire "$FW_LOCK" 30 120; then
	echo "homeproxy: firewall lock busy (holder pid=${HP_LOCK_PEER:-unknown}) -- aborting '$cmd'." >&2
	exit 1
fi
trap 'hp_lock_release "$FW_LOCK"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# Re-verify firewall.active AFTER acquiring the lock: a concurrent `stop`
# removes the flag before tearing down chains, closing the reload-vs-stop
# LAN blackhole race.
if { [ "$cmd" = "reload" ] || [ "$cmd" = "rebuild-cn" ]; } && [ ! -f "$RUN_DIR/firewall.active" ]; then
	exit 0
fi

# --- config ---------------------------------------------------------------
routing_mode=$(uci_get "config.routing_mode"); routing_mode=${routing_mode:-bypass_mainland_china}
proxy_mode=$(uci_get "config.proxy_mode");      proxy_mode=${proxy_mode:-redirect_tproxy}
# meow vocabulary: redirect = TCP REDIRECT arm only; tproxy = UDP TPROXY arm
# only; redirect_tproxy = both. Legacy/unknown values (removed TUN modes,
# and the old "tproxy" = TCP+UDP-TPROXY meaning) degrade to redirect_tproxy,
# the strongest surviving combination. The formal migration is
# migrate_config's job; this is only the defensive fallback.
case "$proxy_mode" in
	redirect|tproxy|redirect_tproxy) ;;
	*)
		echo "homeproxy: WARNING: unknown/legacy proxy_mode='$proxy_mode' -- treating as redirect_tproxy." >&2
		proxy_mode=redirect_tproxy
		;;
esac
_v=$(uci_get "config.ipv6_support"); bool_on "${_v:-0}" && ipv6=1 || ipv6=0
routing_port=$(uci_get "config.routing_port")

redirect_port=$(uci_get "infra.redirect_port"); redirect_port=${redirect_port:-5331}
v6_port=$(uci_get "infra.v6_port");             v6_port=${v6_port:-5334}
tproxy_mark=$(uci_get "infra.tproxy_mark");     tproxy_mark=${tproxy_mark:-101}
table_mark=$(uci_get "infra.table_mark");       table_mark=${table_mark:-100}
self_mark=$(uci_get "infra.self_mark");         self_mark=${self_mark:-100}
common_port=$(uci_get "infra.common_port");     common_port=${common_port:-22,53,80,143,443,465,587,853,873,993,995,5222,8080,8443,9418}

lan_proxy_mode=$(uci_get "control.lan_proxy_mode"); lan_proxy_mode=${lan_proxy_mode:-disabled}
_v=$(uci_get "infra.dns_redirect"); bool_on "${_v:-1}" && dns_redirect=1 || dns_redirect=0
_v=$(uci_get "infra.ntp_redirect"); bool_on "${_v:-1}" && ntp_redirect=1 || ntp_redirect=0

# LAN interface + subnet
# Interfaces to steer: control.listen_interfaces (UCI list) takes priority,
# otherwise auto-detect the LAN bridge. Only existing interfaces are used.
LAN_IFS=$(uci_get "control.listen_interfaces")
if [ -z "$LAN_IFS" ]; then
	if [ "$(uci -q get network.lan.type 2>/dev/null)" = "bridge" ] && ip link show br-lan >/dev/null 2>&1; then
		lan_if=br-lan
	else
		lan_if=$(uci -q get network.lan.device 2>/dev/null); [ -z "$lan_if" ] && lan_if=$(uci -q get network.lan.ifname 2>/dev/null)
		# MiWiFi exposes bridge member lists (space separated) here; use the bridge.
		case "$lan_if" in
			*" "*|*"	"*) lan_if=br-lan ;;
		esac
		[ -z "$lan_if" ] && lan_if=br-lan
	fi
	[ -n "$lan_if" ] && ! ip link show "$lan_if" >/dev/null 2>&1 && lan_if=""
	LAN_IFS="$lan_if"
fi
# Keep only interfaces that actually exist.
LAN_IFS_EXIST=""
for _li in $LAN_IFS; do
	ip link show "$_li" >/dev/null 2>&1 && LAN_IFS_EXIST="$LAN_IFS_EXIST $_li"
done
LAN_IFS=$(echo $LAN_IFS_EXIST)

lan_ip=$(uci -q get network.lan.ipaddr 2>/dev/null)
lan_mask=$(uci -q get network.lan.netmask 2>/dev/null)
lan_net=""
if [ -n "$lan_ip" ] && [ -n "$lan_mask" ]; then
	lan_net=$(ipcalc.sh "$lan_ip" "$lan_mask" 2>/dev/null | awk -F= '/^NETWORK=/{n=$2}/^PREFIX=/{p=$2}END{if(n!=""&&p!="")print n"/"p}')
fi
[ -z "$lan_net" ] && lan_net="192.168.31.0/24"

# LAN IPv6 global non-ULA prefixes across all LAN interfaces (ULA fc00::/7 is
# already exempted unconditionally in emit_local).
lan_net6=""
if [ "$ipv6" = "1" ]; then
	for _li in $LAN_IFS; do
		_p6=$(ip -6 addr show "$_li" 2>/dev/null | awk '/inet6/ && /scope global/ && $2 !~ /^[fF][cCdD]/ {print $2}')
		[ -n "$_p6" ] && lan_net6="$lan_net6 $_p6"
	done
	lan_net6=$(echo $lan_net6)
fi

list_ipv4() { uci_get "control.lan_proxy_ipv4_ips"; }
list_ipv6() { uci_get "control.lan_proxy_ipv6_ips"; }
list_mac()  { uci_get "control.lan_proxy_mac_addrs"; }
direct_ipv4() { uci_get "control.lan_direct_ipv4_ips"; }
direct_ipv6() { uci_get "control.lan_direct_ipv6_ips"; }
direct_mac()  { uci_get "control.lan_direct_mac_addrs"; }
wan_proxy_ipv4() { uci_get "control.wan_proxy_ipv4_ips"; }
wan_proxy_ipv6() { uci_get "control.wan_proxy_ipv6_ips"; }
wan_direct_ipv4() { uci_get "control.wan_direct_ipv4_ips"; }
wan_direct_ipv6() { uci_get "control.wan_direct_ipv6_ips"; }
lan_global_ipv4() { uci_get "control.lan_global_proxy_ipv4_ips"; }
lan_global_ipv6() { uci_get "control.lan_global_proxy_ipv6_ips"; }
lan_global_mac()  { uci_get "control.lan_global_proxy_mac_addrs"; }
lan_gaming_ipv4() { uci_get "control.lan_gaming_mode_ipv4_ips"; }
lan_gaming_ipv6() { uci_get "control.lan_gaming_mode_ipv6_ips"; }
lan_gaming_mac()  { uci_get "control.lan_gaming_mode_mac_addrs"; }

# dnsmasq listen port: the iptables DNS redirect forces clients using a custom
# DNS server back to local dnsmasq, which then applies the conf-dir steering
# rules (written by init.d). dnsmasq itself decides which domains go to
# meow's DNS; we never redirect DNS straight to meow here.
dnsmasq_port=$(uci -q get dhcp.@dnsmasq[0].port 2>/dev/null); dnsmasq_port=${dnsmasq_port:-53}
# A non-numeric or 0 port (dnsmasq DNS disabled) would emit a broken
# `--to-ports` REDIRECT -- cleared here, the DNS arm below then skips+warns.
case "$dnsmasq_port" in
	''|*[!0-9]*) dnsmasq_port="" ;;
	*) [ "$dnsmasq_port" -gt 0 ] 2>/dev/null || dnsmasq_port="" ;;
esac

IP4=iptables
iptables -w 5 -n -L INPUT >/dev/null 2>&1 && IP4="iptables -w 5"
IP6=ip6tables
ip6tables -w 5 -n -L INPUT >/dev/null 2>&1 && IP6="ip6tables -w 5"

# All chains we may have created -- including ones only older revisions emit
# (homeproxy_tun*/homeproxy_mangle_out/_mark from the removed TUN and
# TCP-TPROXY arms) -- so stop_fw can flush+delete them unconditionally.
ALL_CHAINS_NAT="homeproxy_dns homeproxy_ntp homeproxy_redir homeproxy_redir_port homeproxy_redir_act homeproxy_redir_lanac"
ALL_CHAINS_MANGLE="homeproxy_mangle homeproxy_mangle_port homeproxy_mangle_act homeproxy_mangle_lanac homeproxy_mangle_mark homeproxy_mangle_out homeproxy_tun homeproxy_tun_mark homeproxy_tun_lanac"
ALL_CHAINS_FILTER="homeproxy_in homeproxy_fwd homeproxy_fwd_lanac homeproxy_quic_act"
ALL_IPSETS="homeproxy_cn4 homeproxy_cn6 homeproxy_gfw4 homeproxy_gfw6 homeproxy_wan_proxy4 homeproxy_wan_proxy6 homeproxy_wan_direct4 homeproxy_wan_direct6"

# --- teardown -------------------------------------------------------------
# One-shot cleanup of the removed TUN arm (D16). migrate_config writes the
# old infra.tun_name AND tun_mark as "name mark" into
# $RUN_DIR/legacy-tun-name before deleting the UCI keys (files written by
# older revisions carry the name alone -- the mark field is then absent).
# tun_mark/tun_table are gone from the schema, so they are resolved
# best-effort: a value still present in UCI (unmigrated config) wins, then
# the recorded mark, then the historical defaults. Runs on every
# start/stop/reload; everything is a no-op once clean.
cleanup_legacy_tun() {
	local tfile="$RUN_DIR/legacy-tun-name" tname="" tmark_file="" tmark ttable _t _n
	if [ -s "$tfile" ]; then
		set -- $(cat "$tfile" 2>/dev/null)
		tname=${1:-}
		tmark_file=${2:-}
	fi
	tmark=$(uci_get "infra.tun_mark");   tmark=${tmark:-${tmark_file:-102}}
	ttable=$(uci_get "infra.tun_table"); ttable=${ttable:-102}
	# Drain tun fwmark rules from BOTH tables: older revisions shared
	# table_mark for tun and tproxy rules before tun_table existed.
	for _t in "$ttable" "$table_mark"; do
		while ip rule del fwmark "$tmark" lookup "$_t" 2>/dev/null; do :; done
		while ip -6 rule del fwmark "$tmark" lookup "$_t" 2>/dev/null; do :; done
	done
	for _n in $tname singtun0; do
		[ -n "$_n" ] || continue
		ip link show "$_n" >/dev/null 2>&1 || continue
		ip route del default dev "$_n" table "$ttable" 2>/dev/null
		ip -6 route del default dev "$_n" table "$ttable" 2>/dev/null
		ip link set "$_n" down 2>/dev/null
		ip tuntap del mode tun name "$_n" 2>/dev/null || ip link del "$_n" 2>/dev/null
	done
	rm -f "$tfile"
}

# Remove every jump into homeproxy_* chains from the built-in chains (any
# table/hook/interface, including older revisions' OUTPUT and `-i lo`
# re-entry hooks), then flush+delete the chains, destroy the ipsets, drain
# the UDP-TPROXY policy routing and remove the legacy tun device -- in the
# spec cleanup order: chains -> ipsets -> ip rule/route -> tun device.
# Best-effort; missing rules/chains are ignored.
# $1 = "keep_ipsets" (fw3 reload path): the sets are rebuilt right after and
# dnsmasq still answers from its cache without re-adding learned entries, so
# destroying wan_proxy/wan_direct/gfw sets would drop dynamic domain steering
# until every name re-resolves.  Full start/stop destroys them as before.
stop_fw() {
	local ip tbl hooks hook _line _ch _s
	for ip in "$IP4" "$IP6"; do
		# Remove every jump into our chains from the built-in chains, whatever
		# interface/proto or older revision created it. Only probe valid
		# (table, hook) combinations to avoid wasted forks.
		for tbl in nat mangle filter; do
			case "$tbl" in
				nat|mangle) hooks="PREROUTING OUTPUT" ;;
				filter)     hooks="INPUT FORWARD" ;;
			esac
			for hook in $hooks; do
				$ip -t "$tbl" -S "$hook" 2>/dev/null | while read -r _line; do
					case "$_line" in
						*" -j homeproxy_"*)
							set -- $_line; shift  # drop "-A"
							$ip -t "$tbl" -D "$@" 2>/dev/null ;;
					esac
				done
			done
		done
		# Two passes: flush every chain (drops cross-chain jumps), then delete.
		for _ch in $ALL_CHAINS_NAT; do $ip -t nat -F "$_ch" 2>/dev/null; done
		for _ch in $ALL_CHAINS_NAT; do $ip -t nat -X "$_ch" 2>/dev/null; done
		for _ch in $ALL_CHAINS_MANGLE; do $ip -t mangle -F "$_ch" 2>/dev/null; done
		for _ch in $ALL_CHAINS_MANGLE; do $ip -t mangle -X "$_ch" 2>/dev/null; done
		for _ch in $ALL_CHAINS_FILTER; do $ip -F "$_ch" 2>/dev/null; done
		for _ch in $ALL_CHAINS_FILTER; do $ip -X "$_ch" 2>/dev/null; done
	done
	[ "${1:-}" = "keep_ipsets" ] || {
		for _s in $ALL_IPSETS; do ipset destroy "$_s" 2>/dev/null; done
	}
	# UDP-TPROXY policy routing. The v6 rule/route drains cover what pre-meow
	# revisions installed for ipv6_support; `route flush` clears anything
	# left in the table (e.g. a stale tun default route sharing it).
	while ip rule del fwmark "$tproxy_mark" table "$table_mark" 2>/dev/null; do :; done
	while ip -6 rule del fwmark "$tproxy_mark" table "$table_mark" 2>/dev/null; do :; done
	ip route flush table "$table_mark" 2>/dev/null
	ip -6 route flush table "$table_mark" 2>/dev/null
	if [ "${1:-}" != "keep_ipsets" ] || [ "$ntp_redirect" != "1" ] || [ "$lan_proxy_mode" = "disabled" ]; then
		ntp_responder_stop
	fi
	cleanup_legacy_tun
}

# --- LAN NTP (udp/123) ----------------------------------------------------
# LAN clients NTPing foreign servers would otherwise have their UDP
# blackholed (GFW drop or -- on Qualcomm NSS/ECM builds -- the UDP-TPROXY
# attach being stripped on the bridge pass-up path). The homeproxy_ntp nat
# arm REDIRECTs such queries to a tiny local responder, and conntrack maps
# the reply source back onto the queried server, so clients see a normal
# NTP response stamped with the router's vendor-synced clock. LAN-local
# NTP stays reachable: emit_local returns private/local destinations first,
# and the mangle gate exempts :123 from UDP TPROXY so this arm is the sole
# handler. Only installed while a responder socket can actually own :123 --
# on failure the arm is skipped (fail-open: NTP keeps its old direct path).
NTP_RESP_LUA="$(dirname "$0")/ntp_responder.lua"
NTP_RESP_PID="$RUN_DIR/ntp_responder.pid"

# True when a non-loopback IPv4 socket is bound to udp/123 (a 127.0.0.1-bound
# listener cannot receive redirected LAN traffic).
ntp_port_bound() {
	awk 'NR>1 && $2 ~ /:007B$/ && $2 != "0100007F:007B" {f=1} END{exit !f}' \
		/proc/net/udp 2>/dev/null
}

ntp_responder_stop() {
	local _pid _p
	if [ -f "$NTP_RESP_PID" ]; then
		_pid=$(cat "$NTP_RESP_PID" 2>/dev/null)
		case "$_pid" in ''|0|*[!0-9]*) _pid= ;; esac
		if [ -n "$_pid" ] && [ "$_pid" != "$$" ] && [ "$_pid" != "$PPID" ]; then
			case "$(tr '\0' ' ' < "/proc/$_pid/cmdline" 2>/dev/null)" in
				*hp-ntp-super*|*firewall.sh*) kill "$_pid" 2>/dev/null ;;
			esac
		fi
		rm -f "$NTP_RESP_PID"
	fi
	for _p in $(proc_pids 'hp-ntp-super'); do
		[ "$_p" != "$$" ] && [ "$_p" != "$PPID" ] && kill "$_p" 2>/dev/null
	done
	for _p in $(proc_pids 'ntp_responder\.lua'); do
		[ "$_p" != "$$" ] && [ "$_p" != "$PPID" ] && kill "$_p" 2>/dev/null
	done
	return 0
}

# Start the responder supervisor unless a non-loopback v4 socket already owns
# udp/123 (an existing listener or our own healthy responder kept across reload).
# rc: 0 when some responder is guaranteed bound, 1 when the arm must not install.
ntp_responder_start() {
	if [ "${1:-}" = "keep_running" ] && ntp_port_bound; then
		return 0
	fi
	ntp_responder_stop
	# One bounded beat covers the reap of a just-stopped responder so it
	# cannot be mistaken for a live foreign socket.
	sleep 1
	ntp_port_bound && return 0
	if [ ! -f "$NTP_RESP_LUA" ] || ! lua -e 'require("socket")' >/dev/null 2>&1; then
		return 1
	fi
	mkdir -p "$RUN_DIR" 2>/dev/null
	# Place # hp-ntp-super on line 1 so it stays visible even under 132-col `ps w`.
	( command exec sh -c '# hp-ntp-super
		c=""
		trap '\''[ -n "$c" ] && kill "$c" 2>/dev/null; exit 0'\'' TERM INT
		while :; do
			lua "$1" "$2" >/dev/null 2>&1 &
			c=$!
			wait "$c"
			c=""
			sleep 1
		done
	' hp-ntp-super "$NTP_RESP_LUA" "$lan_ip" ) >/dev/null 2>&1 </dev/null &
	echo $! > "$NTP_RESP_PID"
	sleep 1
	if ntp_port_bound; then
		return 0
	fi
	# Do not leak a failing crash-loop supervisor if bind failed.
	ntp_responder_stop
	return 1
}

apply_ntp() {
	local ip="$1"
	$ip -t nat -N homeproxy_ntp 2>/dev/null || $ip -t nat -F homeproxy_ntp
	emit_local "$ip" nat homeproxy_ntp
	$ip -t nat -A homeproxy_ntp -p udp --dport 123 -j REDIRECT --to-ports 123 2>/dev/null
	hook_prerouting "$ip" nat "-p udp --dport 123" homeproxy_ntp
}

# --- filter-table accepts (mirror upstream firewall_pre.uc) -------------
# Self-contained: must also run when LAN steering is disabled (pure server
# deployments still need their listen ports accepted). Inserted at the TOP
# of INPUT because MiWiFi's own chains may end with a blanket REJECT/DROP
# that a tail-appended rule never reaches.
apply_fw_pre() {
	local ip="$1" need_in=0 sect
	# meow's server side runs shadowsocks listeners only -- the same gate
	# generate_server.lua applies as its quarantine predicate (type ~=
	# shadowsocks -> skip). Both loops below must carry the identical
	# predicate, and a failed/empty uci type read resolves to "not ss"
	# (fail-closed: the INPUT hole simply never opens).
	for sect in $(uci -q show "$CFG" 2>/dev/null | sed -n "s/^homeproxy\.\([^.]*\)=server/\1/p"); do
		[ "$(uci -q get "$CFG.$sect.type" 2>/dev/null)" = "shadowsocks" ] \
			&& bool_on "$(uci -q get "$CFG.$sect.enabled")" \
			&& bool_on "$(uci -q get "$CFG.$sect.firewall")" && need_in=1
	done
	[ "$need_in" = "1" ] || return 0
	$ip -N homeproxy_in 2>/dev/null || $ip -F homeproxy_in
	for sect in $(uci -q show "$CFG" 2>/dev/null | sed -n "s/^homeproxy\.\([^.]*\)=server/\1/p"); do
		[ "$(uci -q get "$CFG.$sect.type" 2>/dev/null)" = "shadowsocks" ] || continue
		bool_on "$(uci -q get "$CFG.$sect.enabled")" || continue
		bool_on "$(uci -q get "$CFG.$sect.firewall")" || continue
		local port; port=$(uci -q get "$CFG.$sect.port"); [ -n "$port" ] || continue
		$ip -A homeproxy_in -p tcp --dport "$port" -j ACCEPT 2>/dev/null
		$ip -A homeproxy_in -p udp --dport "$port" -j ACCEPT 2>/dev/null
	done
	$ip -D INPUT -j homeproxy_in 2>/dev/null
	$ip -I INPUT -j homeproxy_in 2>/dev/null
}

# Populate a temp set then swap it into place. ipset swap works even when the
# target is still referenced by live iptables rules (destroy would fail with
# EBUSY and the recreate with EEXIST), so `start` stays idempotent on re-run
# and `rebuild-cn` swaps updated CN lists with a 0 ms leak window.
build_ipset() {
	local name="$1" file="$2" fam="$3"
	local tmp="${name}_$$"
	ipset destroy "$tmp" 2>/dev/null
	ipset create "$tmp" hash:net family "$fam" maxelem 65536 2>/dev/null || return 1
	if [ -n "$file" ] && [ -f "$file" ]; then
		awk -v n="$tmp" '{sub(/^[ \t\r]+/,""); sub(/[ \t\r]+$/,"")} NF && !/^#/ {print "add "n" "$0}' "$file" 2>/dev/null | ipset restore -exist 2>/dev/null
	fi
	if ! ipset create "$name" hash:net family "$fam" maxelem 65536 -exist 2>/dev/null; then
		ipset destroy "$name" 2>/dev/null
		ipset create "$name" hash:net family "$fam" maxelem 65536 2>/dev/null \
			|| { ipset destroy "$tmp" 2>/dev/null; return 1; }
	fi
	ipset swap "$tmp" "$name" 2>/dev/null \
		|| { ipset destroy "$tmp" 2>/dev/null; return 1; }
	ipset destroy "$tmp" 2>/dev/null
}

[ "$cmd" = "stop" ] && { stop_fw; exit 0; }
# Hot-swap CN ipsets in place without flushing or unhooking any iptables chains
# (0 ms direct-leak window; refuses to swap an empty china_ip4.txt).
if [ "$cmd" = "rebuild-cn" ]; then
	if [ "$lan_proxy_mode" = "disabled" ] || [ "$(resolve_outbound_node "$CFG")" = "nil" ]; then
		exit 0
	fi
	case "$routing_mode" in
		bypass_mainland_china|proxy_mainland_china) ;;
		*) exit 0 ;;
	esac
	[ -s "$RES_DIR/china_ip4.txt" ] || {
		echo "homeproxy: rebuild-cn skipped: $RES_DIR/china_ip4.txt is missing or empty." >&2
		exit 1
	}
	build_ipset homeproxy_cn4 "$RES_DIR/china_ip4.txt" inet || exit 1
	if [ "$ipv6" = "1" ] && [ -s "$RES_DIR/china_ip6.txt" ] && ipset list homeproxy_cn6 >/dev/null 2>&1; then
		build_ipset homeproxy_cn6 "$RES_DIR/china_ip6.txt" inet6 || \
			echo "homeproxy: WARNING: v6 CN ipset rebuild failed -- keeping existing homeproxy_cn6." >&2
	fi
	exit 0
fi
# start AND restart both purge first; reload preserves existing ipsets (and
# dnsmasq-learned entries) plus any healthy NTP responder.
case "$cmd" in
	start|restart) stop_fw ;;
	reload)        stop_fw keep_ipsets ;;
esac

# Validate routing_mode (M18): unknown value silently proxies everything.
case "$routing_mode" in
	bypass_mainland_china|proxy_mainland_china|gfwlist|global|custom) ;;
	*)
		echo "homeproxy: invalid routing_mode='$routing_mode' -- aborting." >&2
		stop_fw; exit 1
		;;
esac

mkdir -p "$RUN_DIR"

# Server filter accepts must exist even with LAN steering off, so they are
# applied before the lan_proxy_mode gate.
apply_fw_pre "$IP4"
[ "$ipv6" = "1" ] && apply_fw_pre "$IP6"

if [ "$lan_proxy_mode" = "disabled" ]; then
	echo "homeproxy: LAN proxy disabled; only server filter accepts applied." >&2
	exit 0
fi

# Effective outbound the takeover arms would steer into (shared helper with
# init.d/CLI/watchdog): config.custom_config wins first, then custom routes via
# routing.default_outbound, every other mode via config.main_node. nil ==
# server-only deployment: installing the redirect/tproxy arms would blackhole
# LAN traffic into a nonexistent proxy, so warn and skip them (their mode ipsets
# are skipped too -- an empty-set abort must not tear down a pure-server box).
# The server filter accepts above and the dnsmasq DNS hijack below still run.
outbound_node=$(resolve_outbound_node "$CFG")
if [ "$outbound_node" = "nil" ]; then
	echo "homeproxy: WARNING: no outbound configured (main_node/default_outbound=nil) -- LAN steering arms skipped; only server filter accepts + DNS hijack applied." >&2
fi

# --- ipsets ---------------------------------------------------------------
# dynamic set (no file) -- dnsmasq populates it. -exist keeps entries on a
# re-apply instead of wiping what dnsmasq already learned.
build_ipset_empty() {
	local name="$1" fam="$2" type="${3:-hash:net}"
	ipset create "$name" "$type" family "$fam" maxelem 65536 -exist 2>/dev/null && return 0
	# A same-named set of a different type/family makes -exist fail: replace
	# it. Dynamic members are unusable under the wrong type anyway, and
	# missing the referenced rules entirely is worse than re-learning them.
	ipset destroy "$name" 2>/dev/null
	ipset create "$name" "$type" family "$fam" maxelem 65536 2>/dev/null || return 1
}
load_list_ipset() {
	# $1=ipset-name $2=family $3=space-separated-cidr-list
	# No flush: dnsmasq adds learned IPs to wan_proxy sets via ipset=/
	# directives and never re-adds answers already in its cache -- a flush
	# would drop those entries until the next fresh resolution. Stale static
	# entries linger until a full teardown, which is the safer trade-off.
	local name="$1" fam="$2" list="$3"
	build_ipset_empty "$name" "$fam" || return 1
	[ -n "$list" ] || return 0
	local cidr
	for cidr in $list; do ipset add -exist "$name" "$cidr" 2>/dev/null; done
}

if [ "$outbound_node" != "nil" ] && { [ "$routing_mode" = "bypass_mainland_china" ] || [ "$routing_mode" = "proxy_mainland_china" ]; }; then
	# On fw3 reload, reuse already-populated CN ipsets to eliminate multi-second
	# direct-leak windows when only iptables chains were flushed.
	cn_cnt=$(ipset list homeproxy_cn4 2>/dev/null | awk '/Number of entries/{print $4}')
	[ -z "$cn_cnt" ] && cn_cnt=0
	if [ "$cmd" != "reload" ] || [ "$cn_cnt" -le 0 ]; then
		build_ipset homeproxy_cn4 "$RES_DIR/china_ip4.txt" inet || {
			echo "homeproxy: FATAL: failed to create CN ipset (ipset binary or kmod missing?). Aborting." >&2
			stop_fw; exit 1
		}
		cn_cnt=$(ipset list homeproxy_cn4 2>/dev/null | awk '/Number of entries/{print $4}')
		[ -z "$cn_cnt" ] && cn_cnt=0
	fi
	if [ "$ipv6" = "1" ]; then
		cn6_cnt=$(ipset list homeproxy_cn6 2>/dev/null | awk '/Number of entries/{print $4}')
		[ -z "$cn6_cnt" ] && cn6_cnt=0
		if [ "$cmd" != "reload" ] || [ "$cn6_cnt" -le 0 ]; then
			if ! build_ipset homeproxy_cn6 "$RES_DIR/china_ip6.txt" inet6; then
				echo "homeproxy: WARNING: v6 CN ipset missing -- v6 TCP steering arm will be skipped." >&2
			fi
			cn6_cnt=$(ipset list homeproxy_cn6 2>/dev/null | awk '/Number of entries/{print $4}')
			[ -z "$cn6_cnt" ] && cn6_cnt=0
		fi
	fi
	[ "$cn_cnt" -le 0 ] && {
		if [ "$routing_mode" = "bypass_mainland_china" ]; then
			echo "homeproxy: WARNING: CN ipset empty ($RES_DIR/china_ip4.txt) -- bypass_mainland_china will PROXY ALL traffic." >&2
		elif [ "$routing_mode" = "proxy_mainland_china" ]; then
			echo "homeproxy: FATAL: CN ipset empty -- proxy_mainland_china would PROXY NOTHING (all direct). Aborting." >&2
			stop_fw; exit 1
		fi
	}
	if [ "$ipv6" = "1" ]; then
		[ "$cn6_cnt" -le 0 ] && {
			if [ "$routing_mode" = "bypass_mainland_china" ]; then
				echo "homeproxy: WARNING: v6 CN ipset empty -- bypass_mainland_china will proxy all v6 traffic." >&2
			elif [ "$routing_mode" = "proxy_mainland_china" ]; then
				echo "homeproxy: WARNING: v6 CN ipset empty -- proxy_mainland_china will proxy no v6 traffic (all direct)." >&2
			fi
		}
	fi
fi

if [ "$outbound_node" != "nil" ] && [ "$routing_mode" = "gfwlist" ]; then
	# A missing gfw4 set is fatal, not just silent: the `! --match-set` RETURN
	# rule never installs, inverting gfwlist into proxy-everything.
	build_ipset_empty homeproxy_gfw4 inet hash:ip || {
		echo "homeproxy: FATAL: failed to create gfw ipset -- gfwlist cannot steer traffic. Aborting." >&2
		stop_fw; exit 1
	}
	if [ "$ipv6" = "1" ] && ! build_ipset_empty homeproxy_gfw6 inet6 hash:ip; then
		echo "homeproxy: WARNING: v6 gfw ipset missing -- v6 TCP steering arm will be skipped." >&2
	fi
	[ -s "$RES_DIR/gfw_list.txt" ] || \
		echo "homeproxy: WARNING: gfw_list.txt missing/empty -- gfwlist will proxy nothing (all direct)." >&2
fi

# wan_proxy / wan_direct: only needed when steering arms are installed (skip in pure-server mode).
if [ "$outbound_node" != "nil" ]; then
	load_list_ipset homeproxy_wan_proxy4 inet "$(wan_proxy_ipv4)" || \
		echo "homeproxy: WARNING: wan_proxy4 ipset missing -- always-proxy list rules disabled." >&2
	if [ "$ipv6" = "1" ] && ! load_list_ipset homeproxy_wan_proxy6 inet6 "$(wan_proxy_ipv6)"; then
		echo "homeproxy: WARNING: wan_proxy6 ipset missing." >&2
	fi
	load_list_ipset homeproxy_wan_direct4 inet "$(wan_direct_ipv4)" || \
		echo "homeproxy: WARNING: wan_direct4 ipset missing -- always-direct list rules disabled." >&2
	if [ "$ipv6" = "1" ] && ! load_list_ipset homeproxy_wan_direct6 inet6 "$(wan_direct_ipv6)"; then
		echo "homeproxy: WARNING: wan_direct6 ipset missing." >&2
	fi
fi

cnset4=homeproxy_cn4
cnset6=homeproxy_cn6
route_set4=""
route_set6=""
if [ "$routing_mode" = "bypass_mainland_china" ] || [ "$routing_mode" = "proxy_mainland_china" ]; then
	route_set4="$cnset4"; route_set6="$cnset6"
elif [ "$routing_mode" = "gfwlist" ]; then
	route_set4=homeproxy_gfw4; route_set6=homeproxy_gfw6
fi

# v6 classification-set existence gate. A MISSING inet6 set is worse than an
# empty one: the `-m set --match-set` / `! --match-set` routing rule then
# fails to install at all, inverting the mode into proxy-everything for v6
# (bypass loses its RETURN rule; gfwlist/proxy_mainland lose their
# not-in-set RETURN). Fail open instead: drop the whole v6 TCP arm so v6
# traffic stays direct. Each mode arm is judged independently through
# route_set6 (only one ever assigns it); global/custom leave it empty and
# keep steering v6 via the catch-all. The v4 missing-set cases already
# FATAL-abort above; an empty-but-existing set is not missing -- the
# existing empty-set warns keep their semantics.
v6_steer=1
if [ "$ipv6" = "1" ] && [ -n "$route_set6" ] && ! ipset list "$route_set6" >/dev/null 2>&1; then
	echo "homeproxy: WARNING: v6 routing ipset '$route_set6' missing -- v6 TCP steering arm skipped, all v6 traffic goes direct." >&2
	route_set6=""
	v6_steer=0
fi

# --- shared rule emitters -------------------------------------------------
# local/private destinations -> RETURN (mirrors upstream @homeproxy_local_addr).
# $1=ip $2=table $3=chain
emit_local() {
	local ip="$1" tbl="$2" ch="$3" _p6
	$ip -t "$tbl" -A "$ch" -m conntrack --ctdir REPLY -j RETURN 2>/dev/null
	$ip -t "$tbl" -A "$ch" -m addrtype --dst-type LOCAL -j RETURN 2>/dev/null
	if [ "$ip" = "$IP6" ]; then
		for _p6 in $lan_net6; do
			$ip -t "$tbl" -A "$ch" -d "$_p6" -j RETURN 2>/dev/null
		done
		$ip -t "$tbl" -A "$ch" -d fc00::/7 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d fe80::/10 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d ::1/128 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d ff00::/8 -j RETURN 2>/dev/null
	else
		$ip -t "$tbl" -A "$ch" -d "$lan_net" -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 10.0.0.0/8 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 172.16.0.0/12 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 192.168.0.0/16 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 100.64.0.0/10 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 127.0.0.0/8 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 169.254.0.0/16 -j RETURN 2>/dev/null
		$ip -t "$tbl" -A "$ch" -d 224.0.0.0/3 -j RETURN 2>/dev/null
	fi
}

# routing-mode dst split: which destinations are direct (RETURN) before proxy.
# $1=ip $2=table $3=chain $4=rset (empty if none)
emit_routing() {
	local ip="$1" tbl="$2" ch="$3" rset="$4"
	case "$routing_mode" in
		bypass_mainland_china)
			[ -n "$rset" ] && $ip -t "$tbl" -A "$ch" -m set --match-set "$rset" dst -j RETURN 2>/dev/null ;;
		proxy_mainland_china)
			[ -n "$rset" ] && $ip -t "$tbl" -A "$ch" -m set ! --match-set "$rset" dst -j RETURN 2>/dev/null ;;
		gfwlist)
			[ -n "$rset" ] && $ip -t "$tbl" -A "$ch" -m set ! --match-set "$rset" dst -j RETURN 2>/dev/null ;;
	esac
}

# destination ipset match -> target. $1=ip $2=table $3=chain $4=kind(wan_proxy|wan_direct) $5=target
emit_dst_ipset() {
	local ip="$1" tbl="$2" ch="$3" kind="$4" tgt="$5" set4="" set6=""
	if [ "$kind" = "wan_proxy" ]; then set4=homeproxy_wan_proxy4; set6=homeproxy_wan_proxy6
	elif [ "$kind" = "wan_direct" ]; then set4=homeproxy_wan_direct4; set6=homeproxy_wan_direct6
	else return 0; fi
	# Family-correct: an inet6 set can never match under iptables (and vice
	# versa) -- emitting both leaves dead rules and spurious set references.
	if [ "$ip" = "$IP6" ]; then
		$ip -t "$tbl" -A "$ch" -m set --match-set "$set6" dst -j "$tgt" 2>/dev/null
	else
		$ip -t "$tbl" -A "$ch" -m set --match-set "$set4" dst -j "$tgt" 2>/dev/null
	fi
}

# source-list match (ipv4 list + ipv6 list + mac) -> target.
# $1=ip $2=table $3=chain $4=kind(lan_global|lan_gaming) $5=target
emit_src_list() {
	local ip="$1" tbl="$2" ch="$3" kind="$4" tgt="$5" v4 v6 mac
	if [ "$kind" = "lan_global" ]; then v4=$(lan_global_ipv4); v6=$(lan_global_ipv6); mac=$(lan_global_mac)
	else v4=$(lan_gaming_ipv4); v6=$(lan_gaming_ipv6); mac=$(lan_gaming_mac); fi
	if [ "$ip" = "$IP6" ]; then
		local d; for d in $v6; do $ip -t "$tbl" -A "$ch" -s "$d" -j "$tgt" 2>/dev/null; done
	else
		local d; for d in $v4; do $ip -t "$tbl" -A "$ch" -s "$d" -j "$tgt" 2>/dev/null; done
	fi
	local d; for d in $mac; do $ip -t "$tbl" -A "$ch" -m mac --mac-source "$d" -j "$tgt" 2>/dev/null; done
}

# Build the steering chain (homeproxy_redir / homeproxy_mangle / homeproxy_fwd).
# Jumped to only from emit_gate (which already exempts self_mark).
# Order: local -> wan_proxy -> lan_global -> wan_direct -> routing -> gaming
#        -> catch-all(port-filtered).
# Local/private/REPLY exemptions MUST precede dynamic wan_proxy so DNS
# rebinding or wide CIDRs in wan_proxy can never lock out LAN/SSH/Web UI or
# hijack port-forwarded UDP reply flows.
# $1=ip $2=table $3=chain $4=rset $5=port_target $6=act_target
emit_steering() {
	local ip="$1" tbl="$2" ch="$3" rset="$4" port_tgt="$5" act_tgt="$6"
	$ip -t "$tbl" -N "$ch" 2>/dev/null || $ip -t "$tbl" -F "$ch"
	emit_local "$ip" "$tbl" "$ch"
	# "always proxy" destinations/clients go to the UNFILTERED target:
	# under routing_port=common the port-filtered target would only proxy
	# well-known ports, which is not what an explicit always-proxy list means.
	emit_dst_ipset "$ip" "$tbl" "$ch" wan_proxy "$act_tgt"
	if [ "$routing_mode" != "custom" ]; then
		emit_src_list "$ip" "$tbl" "$ch" lan_global "$act_tgt"
	fi
	emit_dst_ipset "$ip" "$tbl" "$ch" wan_direct RETURN
	emit_routing "$ip" "$tbl" "$ch" "$rset"
	emit_src_list "$ip" "$tbl" "$ch" lan_gaming "$act_tgt"
	$ip -t "$tbl" -A "$ch" -j "$port_tgt"
}

# Build the per-client gate (lanac). PREROUTING (nat/mangle) or FORWARD
# (filter QUIC reject) jumps here.
# $1=ip $2=table $3=chain(gate) $4=steering_target
emit_gate() {
	local ip="$1" tbl="$2" ch="$3" tgt="$4"
	$ip -t "$tbl" -N "$ch" 2>/dev/null || $ip -t "$tbl" -F "$ch"
	# Exact mark exemption: never steer packets stamped with self_mark.
	$ip -t "$tbl" -A "$ch" -m mark --mark "$self_mark" -j RETURN 2>/dev/null
	# Exempt DNS so homeproxy_dns (nat) is the sole owner of UDP/TCP 53.
	[ "$tbl" = "mangle" ] && $ip -t "$tbl" -A "$ch" -p udp --dport 53 -j RETURN 2>/dev/null
	[ "$tbl" = "nat" ] && [ "$dns_arm" = "1" ] && \
		$ip -t "$tbl" -A "$ch" -p tcp --dport 53 -j RETURN 2>/dev/null
	# NTP likewise: while homeproxy_ntp owns udp/123, exempt from UDP TPROXY.
	[ "$tbl" = "mangle" ] && [ "$ntp_arm" = "1" ] && \
		$ip -t "$tbl" -A "$ch" -p udp --dport 123 -j RETURN 2>/dev/null
	# QUIC likewise: while filter/FORWARD owns UDP/80,443 rejection, exempt it
	# up front so wan_proxy / lan_global / catch-all never steer QUIC into
	# UDP TPROXY (which blackholes under ECM and bypasses FORWARD REJECT).
	[ "$tbl" = "mangle" ] && [ "$quic_reject" = "1" ] && \
		$ip -t "$tbl" -A "$ch" -p udp -m multiport --dports 80,443 -j RETURN 2>/dev/null
	if [ "$lan_proxy_mode" = "listed_only" ]; then
		local src_list d
		if [ "$ip" = "$IP6" ]; then src_list=$(list_ipv6); else src_list=$(list_ipv4); fi
		for d in $src_list; do $ip -t "$tbl" -A "$ch" -s "$d" -j "$tgt" 2>/dev/null; done
		for d in $(list_mac); do $ip -t "$tbl" -A "$ch" -m mac --mac-source "$d" -j "$tgt" 2>/dev/null; done
		# not listed -> direct (chain ends, implicit RETURN)
	elif [ "$lan_proxy_mode" = "except_listed" ]; then
		local dlist d
		if [ "$ip" = "$IP6" ]; then dlist=$(direct_ipv6); else dlist=$(direct_ipv4); fi
		for d in $dlist; do $ip -t "$tbl" -A "$ch" -s "$d" -j RETURN 2>/dev/null; done
		for d in $(direct_mac); do $ip -t "$tbl" -A "$ch" -m mac --mac-source "$d" -j RETURN 2>/dev/null; done
		$ip -t "$tbl" -A "$ch" -j "$tgt"            # proxy everyone else
	else   # global / only_proxy
		$ip -t "$tbl" -A "$ch" -j "$tgt"
	fi
}

# Hook a PREROUTING jump for every LAN interface. $1=ip $2=table $3=proto-args $4=chain
hook_prerouting() {
	local ip="$1" tbl="$2" proto="$3" ch="$4" li
	for li in $LAN_IFS; do
		$ip -t "$tbl" -D PREROUTING -i "$li" $proto -j "$ch" 2>/dev/null
		$ip -t "$tbl" -A PREROUTING -i "$li" $proto -j "$ch" 2>/dev/null
	done
}

# --- routing_port=common multiport groups ---------------------------------
# infra.common_port arrives as a comma string (option) or a space string
# (uci list rendering) -- commas fold to spaces and each token must be
# ^[0-9]+$ (1 multiport slot) or ^[0-9]+:[0-9]+$ (a range, which the
# xt_multiport manual counts as TWO slots; conservative counting, one extra
# rule beats an overflowed one). xt_multiport caps --dports at 15 slots:
# over-15 input makes the WHOLE rule fail to install, so valid tokens are
# repacked into <=15-slot groups emitted as identical rules. A garbage
# token warns once and is skipped instead of killing the entire filter;
# when nothing usable remains the port-filter chain stays empty (implicit
# RETURN -> falls through to direct) -- today's broken-rule outcome, but
# visible. Groups are built lazily on first use so `stop` stays silent.
common_port_groups=""
cpg_built=0
# Echo the slot cost of a valid token (1 or 2); rc=1 for garbage.
common_port_slots() {
	local lo hi
	case "$1" in
		*:*:*) return 1 ;;
		*:*)
			lo=${1%%:*}; hi=${1#*:}
			case "$lo" in ''|*[!0-9]*) return 1 ;; esac
			case "$hi" in ''|*[!0-9]*) return 1 ;; esac
			[ "$lo" -ge 1 ] && [ "$lo" -le 65535 ] && [ "$hi" -ge 1 ] && [ "$hi" -le 65535 ] && [ "$lo" -le "$hi" ] || return 1
			echo 2 ;;
		''|*[!0-9]*) return 1 ;;
		*)
			[ "$1" -ge 1 ] && [ "$1" -le 65535 ] || return 1
			echo 1 ;;
	esac
}
build_common_port_groups() {
	[ "$cpg_built" = "1" ] && return 0
	cpg_built=1
	local tok grp="" slots=0 need ok=0
	set -f
	for tok in $(printf '%s' "$common_port" | tr ',' ' '); do
		need=$(common_port_slots "$tok") || {
			echo "homeproxy: WARNING: invalid common_port token '$tok' -- skipped." >&2
			continue
		}
		ok=1
		if [ $((slots + need)) -gt 15 ]; then
			common_port_groups="${common_port_groups:+$common_port_groups;}$grp"
			grp="" slots=0
		fi
		grp="${grp:+$grp,}$tok"
		slots=$((slots + need))
	done
	set +f
	[ -n "$grp" ] && common_port_groups="${common_port_groups:+$common_port_groups;}$grp"
	[ "$ok" = "1" ] || echo "homeproxy: WARNING: no usable common_port tokens -- port-filter chain left empty, traffic falls through to direct." >&2
}
# Emit one identical multiport jump per slot group.
# $1=ip $2=table $3=chain $4=proto $5=target
emit_common_port_rules() {
	local ip="$1" tbl="$2" ch="$3" proto="$4" tgt="$5" g rest
	build_common_port_groups
	rest="$common_port_groups"
	while [ -n "$rest" ]; do
		g=${rest%%;*}
		if [ "$g" = "$rest" ]; then rest=""; else rest=${rest#*;}; fi
		$ip -t "$tbl" -A "$ch" -p "$proto" -m multiport --dports "$g" -j "$tgt" 2>/dev/null
	done
}

# --- TCP redirect (nat) ----------------------------------------------------
# $3 = REDIRECT target port: redirect_port for IPv4, v6_port for IPv6 (each
# family is delivered to its own meow tproxy listener; chain names are shared
# because iptables/ip6tables have independent namespaces).
apply_tcp() {
	local ip="$1" rset="$2" rport="$3"
	# unfiltered action -- used by wan_proxy / lan_global / gaming
	$ip -t nat -N homeproxy_redir_act 2>/dev/null || $ip -t nat -F homeproxy_redir_act
	$ip -t nat -A homeproxy_redir_act -p tcp -j REDIRECT --to-ports "$rport"
	# port-filtered action -- used by catch-all
	$ip -t nat -N homeproxy_redir_port 2>/dev/null || $ip -t nat -F homeproxy_redir_port
	if [ "$routing_port" = "common" ]; then
		emit_common_port_rules "$ip" nat homeproxy_redir_port tcp homeproxy_redir_act
	else
		$ip -t nat -A homeproxy_redir_port -p tcp -j homeproxy_redir_act
	fi
	# steering chain
	emit_steering "$ip" nat homeproxy_redir "$rset" homeproxy_redir_port homeproxy_redir_act
	# gate + PREROUTING hook
	emit_gate "$ip" nat homeproxy_redir_lanac homeproxy_redir
	hook_prerouting "$ip" nat "-p tcp" homeproxy_redir_lanac
}

# --- UDP tproxy (mangle, IPv4 only) ---------------------------------------
# UDP arm: TPROXY delivers to the SAME port TCP REDIRECT uses -- the single
# meow tproxy listener (redirect_port, udp:true). Requires the fwmark -> lo
# policy route (installed before this runs). --tproxy-mark uses a FULL mask:
# a partial mask preserves unrelated mark bits (e.g. MiWiFi QoS), producing a
# composite fwmark the exact-match `ip rule fwmark $tproxy_mark` then fails
# to route -> leaked/dropped traffic. IPv4 only: meow has no v6 UDP TPROXY,
# so ip6tables never gets a mangle rule (v6 UDP stays direct; v6 QUIC
# UDP/80,443 is rejected in filter/FORWARD when quic_reject=1).
apply_tproxy() {
	local ip="$1" rset="$2"
	# Qualcomm NSS/PPE ECM acceleration strips the TPROXY socket attach on
	# the bridge pass-up path (attach succeeds at the target, packets never
	# reach the listener) -- every steered UDP flow silently blackholes on
	# stock MiWiFi images. No selective ECM exemption exists; warn loudly so
	# the dead arm is at least visible (remedy: stop qca-nss-ecm, at the
	# cost of hardware forwarding acceleration).
	if [ -d /sys/module/ecm ]; then
		echo "homeproxy: WARNING: qca-nss-ecm hardware acceleration is loaded -- it breaks UDP TPROXY delivery on this platform; steered UDP may be dead (LAN NTP is unaffected via homeproxy_ntp)." >&2
	fi
	$ip -t mangle -N homeproxy_mangle_act 2>/dev/null || $ip -t mangle -F homeproxy_mangle_act
	$ip -t mangle -A homeproxy_mangle_act -p udp -j TPROXY --on-ip 0.0.0.0 --on-port "$redirect_port" --tproxy-mark "$tproxy_mark/0xffffffff"
	$ip -t mangle -N homeproxy_mangle_port 2>/dev/null || $ip -t mangle -F homeproxy_mangle_port
	if [ "$routing_port" = "common" ]; then
		emit_common_port_rules "$ip" mangle homeproxy_mangle_port udp homeproxy_mangle_act
	else
		$ip -t mangle -A homeproxy_mangle_port -p udp -j homeproxy_mangle_act
	fi
	emit_steering "$ip" mangle homeproxy_mangle "$rset" homeproxy_mangle_port homeproxy_mangle_act
	emit_gate "$ip" mangle homeproxy_mangle_lanac homeproxy_mangle
	hook_prerouting "$ip" mangle "-p udp" homeproxy_mangle_lanac
}

# --- QUIC reject (filter/FORWARD) -----------------------------------------
# Reject proxied UDP/80,443 with ICMP Port Unreachable so browsers fall back
# to TCP immediately instead of stalling on silent mangle DROPs or blackholing
# into ECM-broken UDP TPROXY. Inserted at the TOP of FORWARD so it precedes
# fw3's zone ACCEPT rules. Falls back to DROP if xt_REJECT is unavailable.
# $1=ip $2=rset $3=reject-with
apply_quic_reject() {
	local ip="$1" rset="$2" rej="$3" li
	$ip -t filter -N homeproxy_quic_act 2>/dev/null || $ip -t filter -F homeproxy_quic_act
	$ip -t filter -A homeproxy_quic_act -p udp -j REJECT --reject-with "$rej" 2>/dev/null \
		|| $ip -t filter -A homeproxy_quic_act -p udp -j DROP 2>/dev/null
	emit_steering "$ip" filter homeproxy_fwd "$rset" homeproxy_quic_act homeproxy_quic_act
	emit_gate "$ip" filter homeproxy_fwd_lanac homeproxy_fwd
	for li in $LAN_IFS; do
		$ip -t filter -D FORWARD -i "$li" -p udp -m multiport --dports 80,443 -j homeproxy_fwd_lanac 2>/dev/null
		$ip -t filter -I FORWARD 1 -i "$li" -p udp -m multiport --dports 80,443 -j homeproxy_fwd_lanac 2>/dev/null
	done
}

# --- DNS redirect (nat) ----------------------------------------------------
# Force clients using a custom DNS server back to local dnsmasq (port 53),
# which applies the per-routing_mode conf-dir rules written by init.d. We do
# NOT redirect straight to meow: dnsmasq owns the domain split + ipset
# population. Skipped when the user disables it or dnsmasq already hijacks.
apply_dns() {
	local ip="$1" target="$2"
	$ip -t nat -N homeproxy_dns 2>/dev/null || $ip -t nat -F homeproxy_dns
	emit_local "$ip" nat homeproxy_dns
	$ip -t nat -A homeproxy_dns -p udp --dport 53 -j REDIRECT --to-ports "$target"
	$ip -t nat -A homeproxy_dns -p tcp --dport 53 -j REDIRECT --to-ports "$target"
	hook_prerouting "$ip" nat "-p udp --dport 53" homeproxy_dns
	hook_prerouting "$ip" nat "-p tcp --dport 53" homeproxy_dns
}

# --- apply per arm ----------------------------------------------------------
# UDP is only steered when the user wants UDP proxied (a dedicated UDP node
# or custom routing) -- the same condition that sets `udp:true` on the meow
# tproxy listener -- AND proxy_mode carries the tproxy arm. TCP never uses
# TPROXY (REDIRECT covers it), IPv6 UDP is never intercepted, and router-self
# traffic is never intercepted (no OUTPUT hooks exist).
main_udp_node=$(uci_get "config.main_udp_node"); main_udp_node=${main_udp_node:-nil}
udp_want=0
if [ "$main_udp_node" != "nil" ] || [ "$routing_mode" = "custom" ]; then
	udp_want=1
fi
udp_arm=0
case "$proxy_mode" in
	tproxy|redirect_tproxy) [ "$udp_want" = "1" ] && udp_arm=1 ;;
esac

# Decide DNS hijack arm BEFORE apply_tcp so emit_gate (nat) exempts TCP/53
# whenever homeproxy_dns will own it.
dns_hijacked=0
bool_on "$(uci -q get dhcp.@dnsmasq[0].dns_redirect 2>/dev/null)" && dns_hijacked=1
dns_arm=0
if [ "$dns_redirect" = "1" ] && [ "$dns_hijacked" != "1" ] && [ -n "$dnsmasq_port" ]; then
	dns_arm=1
fi

# LAN NTP arm -- a purely local service, independent of the outbound arms.
# Decided BEFORE apply_tproxy runs so emit_gate can exempt udp/123 from the
# TPROXY chain only when the nat arm is really installed.
ntp_arm=0
if [ "$ntp_redirect" = "1" ]; then
	_ntp_mode=""
	[ "$cmd" = "reload" ] && _ntp_mode="keep_running"
	if ntp_responder_start "$_ntp_mode"; then
		apply_ntp "$IP4"
		ntp_arm=1
	else
		echo "homeproxy: WARNING: ntp_redirect=1 but no responder could own udp/123 (lua/luasocket missing?) -- LAN NTP keeps its direct path." >&2
	fi
fi

# Reject QUIC (UDP/80,443) in filter/FORWARD for bypass/gfwlist/global when
# TCP steering is active so browsers fall back to proxied TCP immediately;
# UDP-only tproxy, proxy_mainland_china, and custom leave QUIC untouched.
# Decided before apply_tproxy so emit_gate (mangle) exempts UDP/80,443 up front.
tcp_arm=0
case "$proxy_mode" in
	redirect|redirect_tproxy) tcp_arm=1 ;;
esac
quic_reject=0
if [ "$outbound_node" != "nil" ] && [ "$tcp_arm" = "1" ]; then
	case "$routing_mode" in
		bypass_mainland_china|gfwlist|global) quic_reject=1 ;;
	esac
fi

# Takeover arms run only with a real outbound; server-only already warned.
if [ "$outbound_node" != "nil" ]; then
	case "$proxy_mode" in
		redirect|redirect_tproxy)
			apply_tcp "$IP4" "$route_set4" "$redirect_port"
			# v6_steer=0 (v6 classification set missing) -> no v6 TCP arm at
			# all: no PREROUTING jump, no chains -> v6 fails open to direct.
			[ "$ipv6" = "1" ] && [ "$v6_steer" = "1" ] && apply_tcp "$IP6" "$route_set6" "$v6_port"
			;;
		tproxy)
			[ "$udp_arm" = "1" ] || echo "homeproxy: WARNING: proxy_mode=tproxy but no UDP steering is configured (main_udp_node=nil, non-custom routing_mode) -- no traffic will be proxied." >&2
			;;
	esac
	if [ "$udp_arm" = "1" ]; then
		if [ "$tproxy_mark" = "$self_mark" ]; then
			echo "homeproxy: WARNING: infra.tproxy_mark ($tproxy_mark) equals infra.self_mark ($self_mark) -- skipping UDP TPROXY arm to prevent routing loop." >&2
		elif ip rule add fwmark "$tproxy_mark" table "$table_mark" pref 100 2>/dev/null \
			&& ip route add local 0.0.0.0/0 dev lo table "$table_mark" 2>/dev/null; then
			apply_tproxy "$IP4" "$route_set4"
		else
			echo "homeproxy: WARNING: failed to install UDP TPROXY policy routing (fwmark=$tproxy_mark table=$table_mark) -- UDP TPROXY arm skipped." >&2
			while ip rule del fwmark "$tproxy_mark" table "$table_mark" 2>/dev/null; do :; done
			ip route flush table "$table_mark" 2>/dev/null
		fi
	fi
	if [ "$quic_reject" = "1" ]; then
		apply_quic_reject "$IP4" "$route_set4" icmp-port-unreachable
		[ "$ipv6" = "1" ] && [ "$v6_steer" = "1" ] && apply_quic_reject "$IP6" "$route_set6" icmp6-port-unreachable
	fi
fi

# DNS redirect to dnsmasq (which steers via conf-dir). Skipped when the user
# disables it or dnsmasq already hijacks DNS, to avoid a double redirect.
if [ "$dns_arm" = "1" ]; then
	apply_dns "$IP4" "$dnsmasq_port"
	[ "$ipv6" = "1" ] && apply_dns "$IP6" "$dnsmasq_port"
elif [ "$dns_redirect" = "1" ] && [ "$dns_hijacked" != "1" ]; then
	echo "homeproxy: WARNING: dnsmasq port is unset/0/non-numeric -- DNS redirect arm skipped." >&2
else
	echo "homeproxy: DNS redirect skipped (dns_redirect=$dns_redirect dnsmasq_hijacked=$dns_hijacked)." >&2
fi

if [ -z "$LAN_IFS" ]; then
	echo "homeproxy: WARNING: no LAN interface found; no LAN traffic will be steered." >&2
fi

echo "homeproxy: firewall rules applied (mode=$proxy_mode routing=$routing_mode lan=$lan_proxy_mode ifaces=$LAN_IFS)." >&2
exit 0
