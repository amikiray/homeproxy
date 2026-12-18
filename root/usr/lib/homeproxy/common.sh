# SPDX-License-Identifier: GPL-2.0-only
# Shared POSIX/ash helpers for HomeProxy scripts (sourced, not executed).
# Target: OpenWrt / BusyBox ash with `set -u`; no bashisms, no flock/pgrep
# requirement.

# Load env.sh with fallback to persistent MiWiFi layout so scripts still work
# during early boot before /etc/homeproxy symlink is recreated.
# $1 = optional caller script directory
hp_load_env() {
	local _sd="${1:-}" _e
	for _e in /etc/homeproxy/env.sh \
		"${_sd:+$_sd/../env.sh}" \
		/data/other_vol/homeproxy/env.sh; do
		[ -n "$_e" ] && [ -f "$_e" ] && { . "$_e"; break; }
	done
	HP_DIR="${HP_DIR:-/etc/homeproxy}"
	HP_LIB_DIR="${HP_LIB_DIR:-/usr/lib/homeproxy}"
	HP_RES_DIR="${HP_RES_DIR:-$HP_DIR/resources}"
	HP_RUN_DIR="${HP_RUN_DIR:-/var/run/homeproxy}"
	HP_MEOW_BIN="${HP_MEOW_BIN:-/usr/bin/meow}"
	export HP_LUAPATH="$HP_LIB_DIR"
}

# UCI truth-table matching OpenWrt config_get_bool / hp.uci_true.
bool_on() {
	case "${1:-}" in
		1|yes|on|true|enabled) return 0 ;;
		*) return 1 ;;
	esac
}

bool_off() {
	case "${1:-}" in
		0|no|off|false|disabled) return 0 ;;
		*) return 1 ;;
	esac
}

# Portable inode and mtime helpers (BusyBox/GNU stat -c first, BSD stat -f fallback).
hp_stat_ino() {
	stat -c %i "$1" 2>/dev/null || stat -f %i "$1" 2>/dev/null || true
}

hp_stat_mtime() {
	stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null || echo 0
}

# Atomic mkdir-based lock with race-safe stale reclaim:
#   - Reads directory inode BEFORE reading pid/mtime, and re-verifies inode
#     matches before unlinking/rmdir, preventing stolen-lock races.
#   - Rejects pid=0 (kill -0 0 always succeeds on our own process group).
#   - Unlinks pidfile before rmdir in BOTH dead-pid and mtime-stale paths
#     (prevents ENOTEMPTY permanent deadlock on empty/corrupt pidfiles).
#   - Uses no file descriptors (cannot leak locks into backgrounded daemons).
# Usage: hp_lock_acquire <lockdir> [timeout_secs=15] [stale_secs=120]
# Sets HP_LOCK_PEER to the live holder PID when contention occurs.
HP_LOCK_PEER=""
hp_lock_acquire() {
	local lk="$1" timeout="${2:-15}" stale="${3:-120}"
	local i=0 reclaims=0 _ino _p _mt _now _stale
	HP_LOCK_PEER=""
	mkdir -p "${lk%/*}" 2>/dev/null
	while :; do
		if mkdir "$lk" 2>/dev/null; then
			if ! printf '%s\n' "$$" >"$lk/pid" 2>/dev/null; then
				rm -f "$lk/pid" 2>/dev/null
				rmdir "$lk" 2>/dev/null
				return 1
			fi
			HP_LOCK_PEER=""
			return 0
		fi
		# Capture inode FIRST so any concurrent recreate invalidates our check.
		_ino=$(hp_stat_ino "$lk")
		_p=$(cat "$lk/pid" 2>/dev/null)
		case "$_p" in ''|0|*[!0-9]*) _p="" ;; esac
		_stale=0
		if [ -n "$_p" ]; then
			HP_LOCK_PEER="$_p"
			if ! kill -0 "$_p" 2>/dev/null; then
				_stale=1
			fi
		else
			HP_LOCK_PEER=""
			_mt=$(hp_stat_mtime "$lk")
			case "$_mt" in ''|*[!0-9]*) _mt=0 ;; esac
			_now=$(date +%s 2>/dev/null || echo 0)
			case "$_now" in ''|*[!0-9]*) _now=0 ;; esac
			if [ -n "$_ino" ] && [ "$_mt" -gt 0 ] && [ "$_now" -gt 0 ] \
				&& [ $((_now - _mt)) -gt "$stale" ]; then
				_stale=1
			fi
		fi
		if [ "$_stale" = "1" ] && [ -n "$_ino" ] && [ "$reclaims" -lt 2 ]; then
			if [ "$(hp_stat_ino "$lk")" = "$_ino" ]; then
				rm -f "$lk/pid" 2>/dev/null
				if rmdir "$lk" 2>/dev/null; then
					reclaims=$((reclaims + 1))
					continue
				fi
			fi
		fi
		[ "$i" -ge "$timeout" ] && return 1
		i=$((i + 1))
		sleep 1
	done
}

# Release a mkdir lock ONLY if our own PID is recorded as its owner.
hp_lock_release() {
	local lk="$1" _p
	[ -d "$lk" ] || return 0
	_p=$(cat "$lk/pid" 2>/dev/null)
	if [ "$_p" = "$$" ]; then
		rm -f "$lk/pid" 2>/dev/null
		rmdir "$lk" 2>/dev/null
	fi
	return 0
}

# Find PIDs matching ERE $1; works with or without pgrep (BusyBox fallback).
# Uses `ps ww` (unlimited width) before `ps w` (132-col cap on BusyBox).
proc_pids() {
	if command -v pgrep >/dev/null 2>&1; then
		pgrep -f "$1" 2>/dev/null
	else
		(ps ww 2>/dev/null || ps w 2>/dev/null) | awk -v pat="$1" -v me="$$" '
			$0 ~ pat && $0 !~ /awk -v pat=/ && $1 ~ /^[0-9]+$/ && $1 != me { print $1 }
		'
	fi
}

proc_running() {
	[ -n "$(proc_pids "$1")" ]
}

# Resolve firewall.sh through fallback chain (survives broken /etc/homeproxy).
resolve_fw() {
	local f
	for f in "${HP_LIB_DIR:-${HP_LUA_DIR:-/usr/lib/homeproxy}}/firewall.sh" \
		/data/other_vol/homeproxy/lib/firewall.sh \
		/usr/lib/homeproxy/firewall.sh; do
		[ -f "$f" ] && { printf '%s\n' "$f"; return 0; }
	done
	return 1
}

# Resolve first executable init script from a colon-separated candidate list.
resolve_init() {
	local rest="$1" f
	while [ -n "$rest" ]; do
		case "$rest" in
			*:*) f=${rest%%:*}; rest=${rest#*:} ;;
			*)   f=$rest; rest="" ;;
		esac
		[ -n "$f" ] && [ -x "$f" ] && { printf '%s\n' "$f"; return 0; }
	done
	return 1
}

# Single source of truth for effective client outbound (init.d/firewall/CLI/watchdog).
resolve_outbound_node() {
	local cfg="${1:-homeproxy}" cc rmode ob
	cc=$(uci -q get "$cfg.config.custom_config" 2>/dev/null)
	if [ -n "$cc" ]; then
		printf 'custom_config\n'
		return 0
	fi
	rmode=$(uci -q get "$cfg.config.routing_mode" 2>/dev/null)
	rmode=${rmode:-bypass_mainland_china}
	if [ "$rmode" = "custom" ]; then
		ob=$(uci -q get "$cfg.routing.default_outbound" 2>/dev/null)
	else
		ob=$(uci -q get "$cfg.config.main_node" 2>/dev/null)
	fi
	printf '%s\n' "${ob:-nil}"
}

# Atomically copy a file with mode 0600 from creation (no world-readable window
# for configs or provider files that hold credentials/private keys).
copy_file_private() { # $1 = src, $2 = dst
	local src="$1" dst="$2" tmp="$2.tmp.$$"
	if ( umask 077; cat "$src" > "$tmp" ) 2>/dev/null && mv -f "$tmp" "$dst" 2>/dev/null; then
		return 0
	fi
	rm -f "$tmp" 2>/dev/null
	return 1
}

# Stage sibling proxy-provider YAML files from $(dirname "$custom_cfg")/providers/
# into $run_dir/providers/ (0600) so `meow -d $run_dir` can load them without
# escaping its home dir or writing to flash at runtime.
sync_custom_providers() { # $1 = custom_cfg, $2 = run_dir (default $RUN_DIR)
	local custom_cfg="$1"
	local run_dir="${2:-${RUN_DIR:-/var/run/homeproxy}}"
	local src_dir prov_dir f base
	src_dir="$(dirname "$custom_cfg")/providers"
	[ -d "$src_dir" ] || return 0
	prov_dir="$run_dir/providers"
	mkdir -p "$prov_dir" || return 1
	for f in "$src_dir"/*.yaml "$src_dir"/*.yml; do
		[ -f "$f" ] || continue
		base=${f##*/}
		copy_file_private "$f" "$prov_dir/$base" || return 1
	done
	return 0
}

# Hot-reload updated geodata rule providers + CN ipsets without restarting meow
# (avoids dropping active LAN/WireGuard/RDP sessions). Returns 0 if applied live,
# non-zero when the caller must fall back to a full service restart (e.g.
# gfwlist/proxy_mainland_china modes whose dnsmasq confs embed list files).
hot_reload_resources() { # $1 = routing_mode (opt), $2 = hp_dir (opt), $3 = run_dir (opt)
	local rmode="${1:-}"
	local hp_dir="${2:-${HP_DIR:-${HP_RES_DIR:+${HP_RES_DIR%/resources}}}}"
	hp_dir="${hp_dir:-/etc/homeproxy}"
	local run_dir="${3:-${RUN_DIR:-/var/run/homeproxy}}"
	local api="${HP_API_URL:-http://127.0.0.1:19290}"
	local p code ok=0 fw

	if [ -z "$rmode" ]; then
		rmode=$(uci -q get homeproxy.config.routing_mode 2>/dev/null)
		rmode=${rmode:-bypass_mainland_china}
	fi
	# Modes that compile resource lists into /tmp/dnsmasq.d/*.conf still need a
	# full restart so dnsmasq reloads the updated domain sets.
	case "$rmode" in
		gfwlist|proxy_mainland_china) return 1 ;;
	esac

	command -v curl >/dev/null 2>&1 || return 1
	proc_running "[m]eow -f $run_dir/meow-c.yaml" || return 1
	curl -fsS --max-time 5 "$api/version" >/dev/null 2>&1 || return 1

	sync_rule_files "$rmode" "$hp_dir" "$run_dir"

	for p in china-domain gfw-domain china-ip4 china-ip6 direct-domain proxy-domain direct-ip proxy-ip; do
		code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -X PUT "$api/providers/rules/$p" 2>/dev/null)
		case "$code" in
			200|204) ok=$((ok + 1)) ;;
			404) ;; # provider not declared in current config
			*) return 1 ;;
		esac
	done
	case "$rmode" in
		bypass_mainland_china|custom)
			[ "$ok" -eq 0 ] && return 1 ;;
	esac

	if [ -f "$run_dir/firewall.active" ] && [ "$rmode" = "bypass_mainland_china" ]; then
		fw=$(resolve_fw) || return 1
		sh "$fw" rebuild-cn >/dev/null 2>&1 || return 1
	fi
	return 0
}

# Materialize a behavior:domain provider file: bare domains get the "+."
# suffix form; prefixed (+. / *. / .) and other lines pass through,
# blanks/comments drop. Atomic same-dir tmp+mv.
domain_list_to_provider() { # $1 = resources file, $2 = providers file
	local tmp="$2.tmp.$$"
	if awk '{sub(/^[ \t\r]+/,"");sub(/[ \t\r]+$/,"");sub(/\.+$/,"")}
		!NF || /^#/ {next}
		/^[A-Za-z0-9_][A-Za-z0-9._-]*$/ {print "+."$0; next}
		{print}' "$1" > "$tmp" 2>/dev/null && mv -f "$tmp" "$2" 2>/dev/null; then
		return 0
	fi
	rm -f "$tmp"
	cp -f "$1" "$2" 2>/dev/null
	return 1
}

# Sync rule-provider lists from $HP_DIR/resources into $RUN_DIR/providers
# and prune stale known files. Shared by init.d and CLI `generate`.
# $1 = routing_mode, $2 = hp_dir (default $HP_DIR), $3 = run_dir (default $RUN_DIR)
sync_rule_files() {
	local rmode="$1"
	local hp_dir="${2:-${HP_DIR:-${HP_RES_DIR:+${HP_RES_DIR%/resources}}}}"
	hp_dir="${hp_dir:-/etc/homeproxy}"
	local run_dir="${3:-${RUN_DIR:-/var/run/homeproxy}}"
	local prov_dir="$run_dir/providers" f want=""
	mkdir -p "$prov_dir" || return 0
	want="china_list.txt gfw_list.txt china_ip4.txt china_ip6.txt"
	for f in direct_list.txt proxy_list.txt; do
		[ -f "$hp_dir/resources/$f" ] && want="$want $f"
	done
	if [ "$rmode" = "custom" ]; then
		for f in direct_ip.txt proxy_ip.txt; do
			[ -f "$hp_dir/resources/$f" ] && want="$want $f"
		done
	fi
	for f in $want; do
		if [ -f "$hp_dir/resources/$f" ]; then
			case "$f" in
				china_list.txt|gfw_list.txt|direct_list.txt|proxy_list.txt)
					if ! domain_list_to_provider "$hp_dir/resources/$f" "$prov_dir/$f"; then
						if command -v log >/dev/null 2>&1; then
							log "Warning: domain transform failed for $f -- installed verbatim copy."
						else
							echo "homeproxy: warning: domain transform failed for $f -- installed verbatim copy." >&2
						fi
					fi ;;
				*)
					cp -f "$hp_dir/resources/$f" "$prov_dir/$f" 2>/dev/null ;;
			esac
		else
			rm -f "$prov_dir/$f"
			if command -v log >/dev/null 2>&1; then
				log "Warning: resource $f missing -- rule-providers referencing it will fail."
			else
				echo "homeproxy: warning: resource $f missing -- rule-providers referencing it will fail." >&2
			fi
		fi
	done
	for f in china_list.txt gfw_list.txt china_ip4.txt china_ip6.txt \
		direct_list.txt proxy_list.txt direct_ip.txt proxy_ip.txt; do
		rm -f "$prov_dir/$f".tmp.*
		case " $want " in
			*" $f "*) ;;
			*) rm -f "$prov_dir/$f" ;;
		esac
	done
}
