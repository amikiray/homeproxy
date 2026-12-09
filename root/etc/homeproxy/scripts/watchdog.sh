#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# HomeProxy watchdog (MiWiFi port). Runs from cron every minute.
# Watches the meow client instance that LAN steering depends on; on
# persistent death it first tries one service restart, then degrades the
# box to direct-only (firewall teardown + dnsmasq restore) and stays out
# of the way until a human restarts the service.
# Usage: watchdog.sh [tick|degrade]
#   tick     one watchdog cycle (default; called by cron)
#   degrade  unconditional teardown right now (CLI firewall-stop backend)

set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

RUN_DIR=/var/run/homeproxy
LOG_PATH=$RUN_DIR/homeproxy.log
STATE=$RUN_DIR/hp_watchdog.state        # "fails=N restarts=N healthy=N"
DEGRADED=$RUN_DIR/hp_watchdog.degraded  # sticky marker
LOCKD=/var/run/hp_watchdog.lock.d
API=http://127.0.0.1:19290              # meow external-controller

FAILS_BEFORE_RESTART=2    # 连续 N 次探测失败 -> 服务级 restart 一次
FAILS_BEFORE_DEGRADE=3    # restart 后再连续 N 次失败 -> degrade
DEGRADE_LOCK_WAIT=130     # degrade 等锁上限(秒);须大于 restart 的 timeout 120

MEM_WARN_KB=81920         # 连续 2 tick MemAvailable < 80MB -> restart meow-c
MEM_CRIT_KB=49152         # MemAvailable < 48MB -> 立即 restart meow-c + 已配置伴生实例
MEM_RESTART_COOLDOWN=600  # 两次内存触发的 restart 最小间隔(秒,单调 uptime)
MEM_BOOT_GRACE=180        # 开机 3min 内不检查(启动期分配未稳定)
MEMLOW_COUNT=/tmp/hp_memlow.count       # 连续低水位 tick 计数
MEMRESTART_UP=/tmp/hp_memrestart.up     # 上次 mem_guard restart 的 monotonic uptime
RSS_WARN_KB=196608                      # 192MB 单实例 VmRSS 警戒线

mkdir -p "$RUN_DIR" 2>/dev/null
log() { printf '%s [hp-watchdog] %s\n' "$(date '+%H:%M:%S')" "$*" >>"$LOG_PATH" 2>/dev/null; }

mem_persist() {  # $1=数值(kB) $2=action $3=trigger $4=字段名(默认 avail)
	local f=/data/other_vol/homeproxy/mem_guard.log k=${4:-avail} sz
	if [ -f "$f" ]; then
		sz=$(wc -c <"$f" 2>/dev/null || echo 0)
		case "$sz" in ''|*[!0-9]*) sz=0 ;; esac
		[ "$sz" -gt 262144 ] && tail -50 "$f" >"$f.tmp" 2>/dev/null && mv -f "$f.tmp" "$f" 2>/dev/null
	fi
	printf '%s %s=%skB action=%s trigger=%s\n' "$(date '+%F %T')" "$k" "$1" "$2" "$3" >>"$f" 2>/dev/null || true
}
uci_get() { uci -q get "homeproxy.$1" 2>/dev/null; }

# --- env + common.sh + optional site-local overrides -----------------------
_hp_self=$(CDPATH= cd "$(dirname "$0")" 2>/dev/null && pwd -P)
for _hp_e in /etc/homeproxy/env.sh "$_hp_self/../env.sh" /data/other_vol/homeproxy/env.sh; do
	[ -f "$_hp_e" ] && { . "$_hp_e"; break; }
done
for _hp_c in "${HP_LIB_DIR:-/usr/lib/homeproxy}/common.sh" \
             "$_hp_self/../lib/common.sh" \
             /data/other_vol/homeproxy/lib/common.sh \
             /usr/lib/homeproxy/common.sh; do
	[ -f "$_hp_c" ] && { . "$_hp_c"; break; }
done
command -v hp_lock_acquire >/dev/null 2>&1 || { log "fatal: common.sh not found"; exit 1; }
# Optional site-local overrides (persistent, never overwritten by upgrades).
# Companion meow instances can be registered via semicolon-separated entries:
#   HP_COMPANION_INSTANCES="name|pgrep_ere|/etc/init.d/x:/data/other_vol/x/init.d/x"
for _hp_le in /etc/homeproxy/local.env "$_hp_self/../local.env" /data/other_vol/homeproxy/local.env; do
	[ -f "$_hp_le" ] && { . "$_hp_le"; break; }
done
unset _hp_self _hp_e _hp_c _hp_le

HP_LUA_DIR="${HP_LIB_DIR:-/usr/lib/homeproxy}"
HP_INIT_CANDS="/etc/init.d/homeproxy:/data/other_vol/homeproxy/init.d/homeproxy"

# --- 探测(§2.1.3):进程存在 AND 事件循环应答 --------------------------------
client_proc_running() {
	proc_running "[m]eow -f $RUN_DIR/meow-c.yaml"
}
api_alive() {
	command -v curl >/dev/null 2>&1 || return 0
	curl -sf --max-time 3 "$API/version" >/dev/null 2>&1
}

# Run an rc.common init script restart with bounded timeout when available.
# Must exec directly (not `sh script`) so rc.common shebang dispatches.
restart_service_init() {
	if command -v timeout >/dev/null 2>&1; then
		timeout 120 "$1" restart >>"$LOG_PATH" 2>&1
	else
		"$1" restart >>"$LOG_PATH" 2>&1
	fi
}

# Monotonic uptime seconds (immune to RTC-less NTP wall-clock jumps).
read_uptime_sec() {
	local u
	u=$(cut -d. -f1 /proc/uptime 2>/dev/null)
	case "$u" in ''|*[!0-9]*) return 1 ;; esac
	printf '%s\n' "$u"
}

in_cooldown() { # $1=up_sec $2=stamp_file
	local up="$1" f="$2" last
	last=$(cat "$f" 2>/dev/null || echo 0)
	case "$last" in ''|*[!0-9]*) return 1 ;; esac
	[ "$last" -gt 0 ] && [ "$up" -ge "$last" ] && [ $((up - last)) -lt "$MEM_RESTART_COOLDOWN" ]
}

# --- 内存水位防线(U4) -----------------------------------------------------
mem_guard() {
	local up avail count cooling init_c rest spec name tail cands init
	local targets done_inits did ptag _k _v

	up=$(read_uptime_sec) || return 0
	[ "$up" -lt "$MEM_BOOT_GRACE" ] && return 0

	avail=""
	while read -r _k _v _; do
		[ "$_k" = "MemAvailable:" ] && { avail=$_v; break; }
	done </proc/meminfo 2>/dev/null
	case "$avail" in ''|*[!0-9]*) return 0 ;; esac

	if [ "$avail" -ge "$MEM_WARN_KB" ]; then
		rm -f "$MEMLOW_COUNT" 2>/dev/null
		return 0
	fi

	cooling=0
	in_cooldown "$up" "$MEMRESTART_UP" && cooling=1

	init_c=$(resolve_init "$HP_INIT_CANDS") || init_c=""

	if [ "$avail" -lt "$MEM_CRIT_KB" ]; then
		[ "$cooling" = "1" ] && return 0
		targets=""; done_inits=" "
		if [ -n "$init_c" ] && proc_running "[m]eow -f $RUN_DIR/meow-"; then
			targets="meow-c|$init_c"
			done_inits="$done_inits$init_c "
		fi
		rest=${HP_COMPANION_INSTANCES:-}
		while [ -n "$rest" ]; do
			case "$rest" in
				*\;*) spec=${rest%%\;*}; rest=${rest#*\;} ;;
				*)    spec=$rest; rest="" ;;
			esac
			case "$spec" in *\|*\|*) ;; *) continue ;; esac
			name=${spec%%|*}; tail=${spec#*|}; cands=${tail#*|}
			[ -n "$name" ] && [ -n "$cands" ] || continue
			init=$(resolve_init "$cands") || continue
			case "$done_inits" in *" $init "*) continue ;; esac
			done_inits="$done_inits$init "
			targets="${targets:+$targets;}$name|$init"
		done
		if [ -z "$targets" ]; then
			log "mem crit (${avail}kB) but no running service/init found -- restart skipped, no cooldown armed."
			return 0
		fi
		logger -t homeproxy-watchdog "mem crit: ${avail}kB, restarting meow services" 2>/dev/null || true
		printf '%s\n' "$up" >"$MEMRESTART_UP" 2>/dev/null || true
		rm -f "$MEMLOW_COUNT" 2>/dev/null
		did=""; ptag=""
		rest=$targets
		while [ -n "$rest" ]; do
			case "$rest" in
				*\;*) spec=${rest%%\;*}; rest=${rest#*\;} ;;
				*)    spec=$rest; rest="" ;;
			esac
			name=${spec%%|*}; init=${spec#*|}
			restart_service_init "$init" || log "WARN: $name restart rc=$?"
			did="${did:+$did + }$name"
			ptag="${ptag:+$ptag|}$name"
		done
		log "mem crit (${avail}kB): restarted $did"
		mem_persist "$avail" "restart-$ptag" crit
		return 10
	fi

	# warn 水位:连续 2 tick 低于才动作
	count=$(cat "$MEMLOW_COUNT" 2>/dev/null || echo 0)
	case "$count" in ''|*[!0-9]*) count=0 ;; esac
	count=$((count + 1))
	printf '%s\n' "$count" >"$MEMLOW_COUNT" 2>/dev/null || true
	[ "$count" -lt 2 ] && return 0
	[ "$cooling" = "1" ] && return 0
	if [ -z "$init_c" ] || ! proc_running "[m]eow -f $RUN_DIR/meow-"; then
		log "mem low (${avail}kB) on $count consecutive ticks but no running homeproxy/init -- restart skipped."
		return 0
	fi
	logger -t homeproxy-watchdog "mem low: ${avail}kB, restarting meow" 2>/dev/null || true
	printf '%s\n' "$up" >"$MEMRESTART_UP" 2>/dev/null || true
	rm -f "$MEMLOW_COUNT" 2>/dev/null
	restart_service_init "$init_c" || log "WARN: meow-c restart rc=$?"
	log "mem low (${avail}kB) on $count consecutive ticks: restarted meow-c"
	mem_persist "$avail" restart-meow-c warn
	return 10
}

# --- 单实例 RSS 防线(按 init 独立单调冷却,支持无 pgrep 的 BusyBox)---------
rss_guard() {
	local up rest spec name tail pat cands init pid rss _k _v did done_inits stamp

	up=$(read_uptime_sec) || return 0
	[ "$up" -lt "$MEM_BOOT_GRACE" ] && return 0

	did=""; done_inits=" "
	rest="meow-c|meow -f .*meow-c\.yaml|$HP_INIT_CANDS;meow-s|meow -f .*meow-s\.yaml|$HP_INIT_CANDS"
	[ -n "${HP_COMPANION_INSTANCES:-}" ] && rest="$rest;$HP_COMPANION_INSTANCES"
	while [ -n "$rest" ]; do
		case "$rest" in
			*\;*) spec=${rest%%\;*}; rest=${rest#*\;} ;;
			*)    spec=$rest; rest="" ;;
		esac
		case "$spec" in *\|*\|*) ;; *) continue ;; esac
		name=${spec%%|*}; tail=${spec#*|}; pat=${tail%%|*}; cands=${tail#*|}
		[ -n "$name" ] && [ -n "$pat" ] && [ -n "$cands" ] || continue
		for pid in $(proc_pids "$pat"); do
			rss=""
			while read -r _k _v _; do
				[ "$_k" = "VmRSS:" ] && { rss=$_v; break; }
			done </proc/$pid/status 2>/dev/null
			case "$rss" in ''|*[!0-9]*) continue ;; esac
			[ "$rss" -lt "$RSS_WARN_KB" ] && continue
			init=$(resolve_init "$cands") || init=""
			if [ -z "$init" ]; then
				[ -f "$RUN_DIR/rss_noinit.$name" ] || {
					log "rss guard: $name pid=$pid ${rss}kB over ${RSS_WARN_KB}kB but no init script -- skipped (once per boot)"
					touch "$RUN_DIR/rss_noinit.$name" 2>/dev/null
				}
				continue
			fi
			stamp="/tmp/hp_rssrestart.$(printf '%s' "$init" | tr -cs 'A-Za-z0-9_' '_').up"
			if in_cooldown "$up" "$stamp"; then
				continue
			fi
			case "$done_inits" in
				*" $init "*)
					log "rss guard: $name pid=$pid ${rss}kB over ${RSS_WARN_KB}kB; $init already restarted this tick -- skipped" ;;
				*)
					logger -t homeproxy-watchdog "rss guard: $name pid=$pid ${rss}kB > ${RSS_WARN_KB}kB, restarting" 2>/dev/null || true
					done_inits="$done_inits$init "
					printf '%s\n' "$up" >"$stamp" 2>/dev/null || true
					restart_service_init "$init" || log "WARN: $name restart rc=$?"
					log "rss guard: restarted $name (pid=$pid ${rss}kB > ${RSS_WARN_KB}kB)"
					mem_persist "$rss" "rss-restart-$name" "pid$pid" rss
					did=1 ;;
			esac
		done
	done
	[ -z "$did" ] && return 0
	return 10
}

# --- degrade(§3.3 撤接管契约顺序:flag -> firewall.sh stop -> dnsmasq)------
do_degrade() {
	rm -f "$RUN_DIR/firewall.active"
	local fw out
	if fw=$(resolve_fw); then
		out=$(sh "$fw" stop 2>&1)
		[ -n "$out" ] && printf '%s\n' "$out" >>"$LOG_PATH" 2>/dev/null
	else
		log "WARN: firewall.sh not found; skipped rule teardown."
	fi
	if ls /tmp/dnsmasq.d/homeproxy_*.conf >/dev/null 2>&1; then
		rm -f /tmp/dnsmasq.d/homeproxy_*.conf
		/etc/init.d/dnsmasq restart >/dev/null 2>&1
	fi
	rm -f "$STATE" 2>/dev/null
	touch "$DEGRADED" 2>/dev/null \
		|| log "WARN: cannot write $DEGRADED -- degraded marker missing (RUN_DIR unwritable?)"
	log "DEGRADED to direct-only (firewall.active removed, rules + dnsmasq confs cleared). Run 'homeproxy restart' to restore."
}

# --- 并发与防重入(统一 mkdir 锁,无 FD 泄漏)---------------------------------
WD_LOCK_HELD=0
wd_cleanup() {
	[ "$WD_LOCK_HELD" = "1" ] && hp_lock_release "$LOCKD"
}
trap 'wd_cleanup' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# --- degrade 子命令(G4 共用后端;不读 enabled——止血永远合法)---------------
if [ "${1:-tick}" = "degrade" ]; then
	if hp_lock_acquire "$LOCKD" "$DEGRADE_LOCK_WAIT" 120; then
		WD_LOCK_HELD=1
	else
		log "WARN: watchdog lock still held after ${DEGRADE_LOCK_WAIT}s -- running degrade anyway."
	fi
	do_degrade
	exit 0
fi

# --- tick:并发互斥 -------------------------------------------------------
if hp_lock_acquire "$LOCKD" 0 120; then
	WD_LOCK_HELD=1
else
	log "WARN: watchdog lock held${HP_LOCK_PEER:+ by pid $HP_LOCK_PEER}; exiting."
	exit 0
fi

# --- 内核日志持久化快照 ---------------------------------------------------
# $RUN_DIR is tmpfs (always empty after reboot): rotating dmesg.last -> dmesg.prev
# once per boot on the first tick guarantees panic evidence is preserved even on
# RTC-less routers whose wall clock jumps backward after reboot.
{
	_dm_dir=/data/other_vol/homeproxy
	_dm_tmp=$_dm_dir/.dmesg.last.tmp
	if [ -d "$_dm_dir" ] && {
		date '+# %Y-%m-%d %H:%M:%S'
		printf '# uptime: '; cat /proc/uptime
		free
		printf '# loadavg: '; cat /proc/loadavg
		printf '# nf_conntrack_count: %s\n' \
			"$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)"
		ps w
		dmesg | tail -200
	} >"$_dm_tmp" 2>/dev/null && [ -s "$_dm_tmp" ]; then
		if [ ! -f "$RUN_DIR/dmesg.rotated" ]; then
			[ -f "$_dm_dir/dmesg.last" ] && mv "$_dm_dir/dmesg.last" "$_dm_dir/dmesg.prev" 2>/dev/null
			touch "$RUN_DIR/dmesg.rotated" 2>/dev/null
		fi
		mv -f "$_dm_tmp" "$_dm_dir/dmesg.last" 2>/dev/null
	else
		rm -f "$_dm_tmp" 2>/dev/null
	fi
} || true

# --- D-state 异常陷阱 ---------------------------------------------------
{
	_an=/data/other_vol/homeproxy/anomaly.log
	_dset=$(ps w 2>/dev/null | awk '$4 ~ /^D/ {print $1}' | sort -n)
	_dprev=$(cat "$RUN_DIR/dstate.last" 2>/dev/null)
	if [ -n "$_dset" ] && [ "$_dset" != "$_dprev" ] && [ -d /data/other_vol/homeproxy ]; then
		if [ -f "$_an" ]; then
			_sz=$(wc -c <"$_an" 2>/dev/null || echo 0)
			case "$_sz" in ''|*[!0-9]*) _sz=0 ;; esac
			[ "$_sz" -gt 262144 ] && tail -200 "$_an" >"$_an.tmp" 2>/dev/null && mv -f "$_an.tmp" "$_an"
		fi
		{
			echo "=== $(date '+%Y-%m-%d %H:%M:%S') uptime=$(cut -d. -f1 /proc/uptime 2>/dev/null)s ==="
			for _d in $_dset; do
				echo "--- pid=$_d comm=$(cat /proc/$_d/comm 2>/dev/null) wchan=$(cat /proc/$_d/wchan 2>/dev/null)"
				cat /proc/$_d/stack 2>/dev/null | head -12
			done
		} >>"$_an" 2>/dev/null
	fi
	printf '%s\n' "$_dset" >"$RUN_DIR/dstate.last" 2>/dev/null
} || true

# --- 门控(§2.1.2) --------------------------------------------------------
bool_off "$(uci_get config.enabled)" && exit 0
bool_off "$(uci_get infra.watchdog)" && exit 0

# sticky degraded:已降级状态下,只有人工 restart(flag 重新出现)才解除
if [ -f "$DEGRADED" ]; then
	[ -f "$RUN_DIR/firewall.active" ] && rm -f "$DEGRADED" || exit 0
fi

# --- 内存与单实例 RSS 防线 ------------------------------------------------
# Runs before the outbound_node=nil exit so pure-server meow-s and companion
# instances remain protected when meow-c is not configured.
mem_guard
[ "$?" = "10" ] && exit 0
rss_guard
[ "$?" = "10" ] && exit 0

# meow-c 预期判定(与 init.d/install.sh/firewall.sh 同一公式)
routing_mode=$(uci_get config.routing_mode); routing_mode=${routing_mode:-bypass_mainland_china}
outbound_node=$(resolve_outbound_node homeproxy)
[ "$outbound_node" = "nil" ] && { rm -f "$STATE"; exit 0; }

# 有接管事实才有降级对象
lan_proxy_mode=$(uci_get control.lan_proxy_mode); lan_proxy_mode=${lan_proxy_mode:-disabled}
stakes=0
bool_off "$lan_proxy_mode" || { [ -f "$RUN_DIR/firewall.active" ] && stakes=1; }
ls /tmp/dnsmasq.d/homeproxy_*.conf >/dev/null 2>&1 && stakes=1
[ "$stakes" = "0" ] && exit 0

# --- 状态机(§2.1.5;$STATE 是 tmpfs,重启自然清零)--------------------------
fails=0; restarts=0; healthy=0
state_get() { tr ' ' '\n' <"$STATE" 2>/dev/null | grep "^$1=" | head -n 1 | cut -d= -f2; }
if [ -f "$STATE" ]; then
	fails=$(state_get fails)
	restarts=$(state_get restarts)
	healthy=$(state_get healthy)
fi
case "$fails"    in ''|*[!0-9]*) fails=0    ;; esac
case "$restarts" in ''|*[!0-9]*) restarts=0 ;; esac
case "$healthy"  in ''|*[!0-9]*) healthy=0  ;; esac
write_state() { printf 'fails=%s restarts=%s healthy=%s\n' "$fails" "$restarts" "$healthy" >"$STATE" 2>/dev/null; }

p_ok=0; a_ok=0
if client_proc_running; then
	p_ok=1
	api_alive && a_ok=1
fi

if [ "$p_ok" = "1" ] && [ "$a_ok" = "1" ]; then
	if ! bool_off "$lan_proxy_mode" && [ -f "$RUN_DIR/firewall.active" ] \
		&& command -v iptables >/dev/null 2>&1; then
		need_nat=0; need_mangle=0; need_dns=0; need_quic=0
		proxy_mode=$(uci_get config.proxy_mode); proxy_mode=${proxy_mode:-redirect_tproxy}
		case "$proxy_mode" in
			redirect) need_nat=1 ;;
			tproxy)   need_mangle=1 ;;
			*)        need_nat=1; need_mangle=1 ;;
		esac
		main_udp_node=$(uci_get config.main_udp_node); main_udp_node=${main_udp_node:-nil}
		[ "$main_udp_node" = "nil" ] && [ "$routing_mode" != "custom" ] && need_mangle=0
		if [ "$need_nat" = "1" ]; then
			case "$routing_mode" in
				bypass_mainland_china|gfwlist|global) need_quic=1 ;;
			esac
		fi
		_dr=$(uci_get infra.dns_redirect)
		if bool_on "${_dr:-1}" \
			&& ! bool_on "$(uci -q get dhcp.@dnsmasq[0].dns_redirect 2>/dev/null)"; then
			dnsmasq_port=$(uci -q get dhcp.@dnsmasq[0].port 2>/dev/null); dnsmasq_port=${dnsmasq_port:-53}
			case "$dnsmasq_port" in
				''|*[!0-9]*) ;;
				*) [ "$dnsmasq_port" -gt 0 ] 2>/dev/null && need_dns=1 ;;
			esac
		fi
		missing=""
		[ "$need_nat" = "1" ] \
			&& ! iptables -t nat -S PREROUTING 2>/dev/null | grep -q ' -j homeproxy_redir_lanac' \
			&& missing="$missing redir(nat)"
		[ "$need_mangle" = "1" ] \
			&& ! iptables -t mangle -S PREROUTING 2>/dev/null | grep -q ' -j homeproxy_mangle_lanac' \
			&& missing="$missing tproxy(mangle)"
		[ "$need_quic" = "1" ] \
			&& ! iptables -t filter -S FORWARD 2>/dev/null | grep -q ' -j homeproxy_fwd_lanac' \
			&& missing="$missing quic(filter)"
		[ "$need_dns" = "1" ] \
			&& ! iptables -t nat -S PREROUTING 2>/dev/null | grep -q ' -j homeproxy_dns' \
			&& missing="$missing dns(nat)"
		if [ -n "$missing" ]; then
			log "steering jump(s) missing ($missing ) while meow is alive -- re-applying firewall."
			fw=$(resolve_fw) && {
				out=$(sh "$fw" reload 2>&1)
				[ -n "$out" ] && printf '%s\n' "$out" >>"$LOG_PATH" 2>/dev/null
			}
		fi
	fi
	fails=0
	healthy=$((healthy+1))
	[ "$healthy" -ge 2 ] && restarts=0
	write_state
	exit 0
fi

fails=$((fails+1)); healthy=0
log "meow-c probe failed (proc=$([ "$p_ok" = "1" ] && echo up || echo down), api=$([ "$a_ok" = "1" ] && echo up || echo down)) fails=$fails restarts=$restarts"

if [ "$restarts" -eq 0 ] && [ "$fails" -ge "$FAILS_BEFORE_RESTART" ]; then
	INIT=$(resolve_init "$HP_INIT_CANDS") || INIT=""
	log "meow-c dead for $fails consecutive ticks -- restarting service once."
	if [ -n "$INIT" ]; then
		restart_service_init "$INIT" || log "WARN: $INIT restart rc=$?"
	else
		log "WARN: no init script (/etc/init.d/homeproxy or /data/other_vol fallback); restart skipped."
	fi
	restarts=1
	fails=0
	write_state
	exit 0
fi

if [ "$restarts" -ge 1 ] && [ "$fails" -ge "$FAILS_BEFORE_DEGRADE" ]; then
	log "meow-c still dead $fails ticks after service restart -- degrading to direct-only."
	do_degrade
	exit 0
fi

write_state
exit 0
