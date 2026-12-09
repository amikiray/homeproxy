#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Companion chain health probe & 3-stage recovery ladder (cron */5).
# Ramfs symlink + dropbear host key restore is owned by boot.d/10-meow-chain.sh;
# process crash resurrection is shared with watchdog.sh via /tmp/meow-chain.lock.
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

DIR="${CHAIN_DIR:-/data/other_vol/meow-chain}"
INIT=/etc/init.d/meow-chain
[ -x "$INIT" ] || INIT="$DIR/init.d/meow-chain"
FAIL=/tmp/meow-chain.check.fail   # process-down consecutive counter
MAX=6                             # 6 misses -> skip one cycle then retry
CFAIL=/tmp/meow-chain.chain.fail  # chain-dead consecutive counter
LOCK=/tmp/meow-chain.lock         # global single-flight lock (shared with boot.d)
API_BASE="${CHAIN_API_BASE:-http://127.0.0.1:19091}"
CHAIN_PROXY="${CHAIN_PROXY:-http://127.0.0.1:12092}"
CHAIN_POOL_A_ENC="${CHAIN_POOL_A_ENC:-PoolA}"
CHAIN_POOL_B_ENC="${CHAIN_POOL_B_ENC:-PoolB}"
CHAIN_MAIN_ENC="${CHAIN_MAIN_ENC:-TransitPool}"
CHAIN_PROBE_ENC="${CHAIN_PROBE_ENC:-http%3A%2F%2F203.0.113.10%3A18999%2F}"
CHAIN_EXT_PROBE="${CHAIN_EXT_PROBE:-http://www.gstatic.com/generate_204}"
SUB_PROFILES="${SUB_PROFILES:-subA subB}"

for _c in /data/other_vol/homeproxy/lib/common.sh /etc/homeproxy/lib/common.sh /usr/lib/homeproxy/common.sh; do
	[ -f "$_c" ] && { . "$_c"; break; }
done

log_err() { printf '%s meow-chain check: %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')" "$*" >&2; }

once() {
	_mf="/tmp/meow-chain.$1"
	[ -e "$_mf" ] && return 0
	: >"$_mf" 2>/dev/null
	log_err "$2"
}

probe() {
	curl -s -o /dev/null -w '%{http_code}' -x "$CHAIN_PROXY" \
		--connect-timeout 6 --max-time 10 "$CHAIN_EXT_PROBE" 2>/dev/null
}

force_group_probe() {
	for _g in "$CHAIN_POOL_A_ENC" "$CHAIN_POOL_B_ENC" "$CHAIN_MAIN_ENC"; do
		curl -sS -o /dev/null --max-time 15 \
			"$API_BASE/group/$_g/delay?url=$CHAIN_PROBE_ENC&timeout=5000" 2>/dev/null || true
	done
}

run_tmo() {
	_t="$1"; shift
	if command -v timeout >/dev/null 2>&1; then
		timeout "$_t" "$@"
	else
		once notmo "timeout absent, spawning unbounded"
		"$@"
	fi
}

read_counter() {
	_v="$(cat "$1" 2>/dev/null || echo 0)"
	case "$_v" in ''|*[!0-9]*) _v=0 ;; esac
	_v=${_v##"${_v%%[!0]*}"}; _v=${_v:-0}
	[ "${#_v}" -gt 7 ] && _v=0
	printf '%s' "$_v"
}

# 1) Global single-flight lock covering BOTH down-start and chain-probe arms.
#    Every child spawn closes fd9 via 9>&- so daemons cannot inherit the lock.
if { command exec 9>"$LOCK"; } 2>/dev/null; then
	if command -v flock >/dev/null 2>&1; then
		flock -n 9 || exit 0
	else
		once nolock "flock absent, running lockless"
	fi
else
	once nolock "lock fd9 open failed, running lockless"
fi

# 2) Liveness check (zero /proc/<pid>/cmdline stderr noise).
run=0
if command -v proc_running >/dev/null 2>&1; then
	proc_running '[m]eow -f .*meow-chain\.yaml' && run=1
elif (ps ww 2>/dev/null || ps w 2>/dev/null) | grep -q '[m]eow -f .*meow-chain\.yaml'; then
	run=1
fi

# 3) Down arm: start meow-chain with bounded backoff.
if [ "$run" = 0 ]; then
	n=$(( $(read_counter "$FAIL") + 1 ))
	if [ "$n" -gt "$MAX" ]; then
		log_err "still down after $MAX starts, backing off this cycle"
		echo 0 >"$FAIL" 2>/dev/null || true
		exit 0
	fi
	echo "$n" >"$FAIL" 2>/dev/null || true
	[ -x "$INIT" ] && run_tmo 60 "$INIT" start 9>&-
	exit 0
fi

# 4) Running arm: keep homeproxy_wan_direct4 seeded for all configured providers.
rm -f "$FAIL"
if [ -x "$DIR/update-sub.sh" ]; then
	for _p in $SUB_PROFILES; do
		sh "$DIR/update-sub.sh" --seed-only "$_p" 9>&- >/dev/null 2>&1 || true
	done
fi

# Uptime grace (fail-closed: WAN may still be coming up).
up=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
case "$up" in ''|*[!0-9]*) up=0 ;; esac
[ "$up" -lt 600 ] && exit 0

if ! command -v curl >/dev/null 2>&1; then
	once nocurl "curl absent, chain probe disabled"
	exit 0
fi
curl --connect-timeout 1 --max-time 1 -s -o /dev/null http://127.0.0.1/ 2>/dev/null
[ $? = 2 ] && { once badcurl "curl missing timeout flags, chain probe disabled"; exit 0; }

# 5) Chain probe: 2xx/3xx = healthy; 15s re-probe absorbs transient blips.
code=$(probe)
case "$code" in 2*|3*) ;; *) sleep 15; code=$(probe) ;; esac
case "$code" in 2*|3*) rm -f "$CFAIL"; exit 0 ;; esac

# 6) Still dead: bump counter (fail-closed if counter file unwritable).
n=$(( $(read_counter "$CFAIL") + 1 ))
echo "$n" >"$CFAIL" || { once cfwrite "CFAIL unwritable, count frozen"; exit 0; }

if [ "$n" -eq 1 ]; then
	# Step 1 (non-disruptive): force fresh delay probe on relay + fallback groups
	# to break lazy:true stale pick without dropping active connections.
	log_err "chain dead ($n), forcing group delay re-probe"
	force_group_probe
	sleep 5
	code=$(probe)
	case "$code" in
		2*|3*) rm -f "$CFAIL"; log_err "recovered after group delay re-probe"; exit 0 ;;
	esac
elif [ "$n" -eq 2 ]; then
	# Step 2: bounded restart + immediate delay probe (breaks selector-cache stickiness).
	log_err "chain dead ($n), restarting meow-chain"
	run_tmo 120 "$INIT" restart 9>&-
	sleep 3
	force_group_probe
elif [ "$n" -eq 3 ] || { [ "$n" -le 48 ] && [ $((n % 6)) -eq 0 ]; } \
	|| { [ "$n" -gt 48 ] && [ $((n % 24)) -eq 0 ]; }; then
	# Step 3: refresh configured providers with bounded decay (30m up to ~4h, then ~2h).
	if cd "$DIR" && [ -x update-sub.sh ]; then
		log_err "chain dead ($n), refreshing providers: $SUB_PROFILES"
		for _p in $SUB_PROFILES; do
			run_tmo 300 sh update-sub.sh "$_p" 9>&- || true
		done
	else
		once updskip "update-sub arm skipped: cd $DIR or -x failed"
	fi
fi

[ $((n % 12)) -eq 0 ] && log_err "chain dead $n consecutive probes, upstream assumed"
exit 0
