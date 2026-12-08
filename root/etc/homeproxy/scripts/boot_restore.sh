#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Idempotent post-boot restorer for homeproxy on LuCI-less MiWiFi routers.
#
# Recreates volatile /etc bits (/etc/homeproxy symlink, /etc/init.d/* symlinks,
# /etc/profile.d/homeproxy.sh) from persistent /data/other_vol/homeproxy and
# starts services post-reboot without overriding intentional user stops.

set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
HP=/data/other_vol/homeproxy
INITD=/etc/init.d
RUN=/var/run/homeproxy
LOG=$RUN/homeproxy.log
mkdir -p "$RUN" 2>/dev/null
log() { printf '%s [hp-restore] %s\n' "$(date '+%H:%M:%S')" "$*" >>"$LOG" 2>/dev/null; }

for _hp_c in "$HP/lib/common.sh" /usr/lib/homeproxy/common.sh; do
	[ -f "$_hp_c" ] && { . "$_hp_c"; break; }
done
unset _hp_c
command -v hp_lock_acquire >/dev/null 2>&1 || { log "fatal: common.sh not found"; exit 1; }

# Concurrency guard: auto_start + cron tick can race on the same boot.
# Uses mkdir lock (zero FD leaks into started services; works without flock).
LOCKD=/var/run/hp_restore.lock.d
if ! hp_lock_acquire "$LOCKD" 0 120; then
	log "another restore in progress${HP_LOCK_PEER:+ (pid $HP_LOCK_PEER)}, exiting."
	exit 0
fi
trap 'hp_lock_release "$LOCKD"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# Merge files from a premature real directory $1 into persistent $2 without
# overwriting existing files on $2 (POSIX/BusyBox-safe; no GNU tar -k).
# Writes the listing to a temp file first so cd/find failures are never masked
# by a pipeline's right-hand `while read` exit status.
merge_missing_dir() {
	local src="$1" dst="$2" rel d tmp="$RUN/.merge_list.$$" rc=0
	if ! ( cd "$src" && find . ! -name '.' ) >"$tmp" 2>/dev/null; then
		rm -f "$tmp"
		return 1
	fi
	while IFS= read -r rel; do
		rel=${rel#./}
		[ -n "$rel" ] || continue
		if [ -d "$src/$rel" ] && [ ! -L "$src/$rel" ]; then
			mkdir -p "$dst/$rel" || { rc=1; break; }
		elif [ ! -e "$dst/$rel" ] && [ ! -L "$dst/$rel" ]; then
			d=$(dirname "$dst/$rel")
			mkdir -p "$d" || { rc=1; break; }
			cp -a "$src/$rel" "$dst/$rel" 2>/dev/null \
				|| cp -p "$src/$rel" "$dst/$rel" 2>/dev/null \
				|| { rc=1; break; }
		fi
	done <"$tmp"
	rm -f "$tmp"
	return "$rc"
}

# 1. /etc/homeproxy symlink (resources + scripts resolve through it)
if [ -L /etc/homeproxy ]; then
	# Avoid non-atomic unlink+symlink every 5 min when target is already right.
	[ "$(readlink /etc/homeproxy 2>/dev/null)" = "$HP" ] || ln -sfn "$HP" /etc/homeproxy 2>/dev/null
elif [ -d /etc/homeproxy ] && [ -d "$HP" ]; then
	if merge_missing_dir /etc/homeproxy "$HP"; then
		log "merged stale /etc/homeproxy into $HP (existing files kept)"
		rm -rf /etc/homeproxy
		ln -sfn "$HP" /etc/homeproxy 2>/dev/null
		log "replaced real /etc/homeproxy dir with symlink -> $HP"
	else
		log "WARN: failed to merge stale /etc/homeproxy into $HP; keeping dir intact."
	fi
elif [ ! -e /etc/homeproxy ]; then
	ln -sfn "$HP" /etc/homeproxy 2>/dev/null
	log "created /etc/homeproxy -> $HP"
fi

# 1b. Re-assert exec bits only when missing (avoid needless UBIFS writes every tick).
for _f in "$HP"/scripts/*.sh "$HP"/lib/firewall.sh "$HP"/init.d/*; do
	[ -f "$_f" ] && [ ! -x "$_f" ] && chmod +x "$_f" 2>/dev/null
done

# 1c. ECM wedge mitigation (idempotent, no-ops when ECM/debugfs is absent).
if [ -d /sys/kernel/debug/ecm ]; then
	sysctl -w net.ecm.sfe_fse_enable=0 >/dev/null 2>&1
	sysctl -w net.ecm.sfe_fast_xmit_enable=0 >/dev/null 2>&1
	echo 1 >/sys/kernel/debug/ecm/front_end_ipv4_stop 2>/dev/null
	echo 1 >/sys/kernel/debug/ecm/front_end_ipv6_stop 2>/dev/null
fi
ubus call system watchdog '{"frequency":2,"magicclose":true}' >/dev/null 2>&1

# 2. init.d scripts -> persistent copies on /data/other_vol.
#    Track homeproxy and homeproxy-web independently so recreating one
#    does not unexpectedly start the other if the user stopped it.
need_start_hp=0
need_start_web=0
for s in homeproxy homeproxy-web; do
	if [ ! -e "$INITD/$s" ]; then
		[ -f "$HP/init.d/$s" ] || { log "missing $HP/init.d/$s -- skip."; continue; }
		ln -sfn "$HP/init.d/$s" "$INITD/$s" 2>/dev/null
		[ -x "$HP/init.d/$s" ] || chmod +x "$HP/init.d/$s" 2>/dev/null
		[ "$s" = "homeproxy" ] && need_start_hp=1 || need_start_web=1
		log "recreated $INITD/$s"
	fi
done

# 3. PATH helper for interactive shells
if [ ! -e /etc/profile.d/homeproxy.sh ]; then
	mkdir -p /etc/profile.d 2>/dev/null
	printf 'export PATH="$PATH:/data/other_vol/bin:/data/other_vol/homeproxy/bin"\n' \
		> /etc/profile.d/homeproxy.sh 2>/dev/null
	log "created /etc/profile.d/homeproxy.sh"
fi

# 4. Start services post-reboot (or retry up to 3 times if an early-boot start
#    failed before network/procd settled). Never overrides an intentional stop.
RETRY_FILE="$RUN/hp_start.retry"
if [ "$need_start_hp" = "0" ] && [ -f "$RETRY_FILE" ]; then
	_rcnt=$(cat "$RETRY_FILE" 2>/dev/null)
	case "$_rcnt" in ''|*[!0-9]*) _rcnt=0 ;; esac
	if [ "$_rcnt" -lt 3 ] && ! proc_running "[m]eow -f $RUN/meow-"; then
		need_start_hp=1
		log "retrying previous failed early-boot homeproxy start (attempt $((_rcnt + 1))/3)."
	else
		rm -f "$RETRY_FILE" 2>/dev/null
	fi
fi

if [ "$need_start_hp" = "1" ]; then
	if bool_off "$(uci -q get homeproxy.config.enabled 2>/dev/null)"; then
		log "homeproxy disabled (config.enabled falsy) -- init script restored, service NOT started."
		rm -f "$RETRY_FILE" 2>/dev/null
	else
		log "starting homeproxy."
		_hrc=0
		"$INITD/homeproxy" start >/dev/null 2>&1 || _hrc=$?
		if [ "$_hrc" = "0" ] || [ "$_hrc" = "2" ]; then
			rm -f "$RETRY_FILE" 2>/dev/null
		else
			log "homeproxy start returned $_hrc"
			_rcnt=$(cat "$RETRY_FILE" 2>/dev/null)
			case "$_rcnt" in ''|*[!0-9]*) _rcnt=0 ;; esac
			printf '%s\n' "$((_rcnt + 1))" >"$RETRY_FILE" 2>/dev/null || true
		fi
	fi
fi

if [ "$need_start_web" = "1" ]; then
	# homeproxy-web is NOT gated on config.enabled: it is the recovery channel.
	log "starting homeproxy-web."
	"$INITD/homeproxy-web" start >/dev/null 2>&1 || log "homeproxy-web start returned $?"
fi

# 5. Optional site-local post-restore hooks ($HP/boot.d/*.sh)
if [ -d "$HP/boot.d" ]; then
	for _hook in "$HP/boot.d"/*.sh; do
		[ -f "$_hook" ] || continue
		_hout=$(sh "$_hook" 2>&1); _hrc=$?
		[ -n "$_hout" ] && log "boot.d/${_hook##*/}: $_hout"
		[ "$_hrc" != "0" ] && log "WARN: boot.d/${_hook##*/} returned $_hrc"
	done
fi
exit 0
