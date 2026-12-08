#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Boot / ramfs persistence hook for a companion meow chain instance.
# Install to /etc/homeproxy/boot.d/10-meow-chain.sh (invoked by boot_restore.sh).
# Idempotent: only mutates ramfs links/files when missing or drifted.
set -u

CHAIN_DIR="${CHAIN_DIR:-/data/other_vol/meow-chain}"
CHAIN_INIT_SRC="$CHAIN_DIR/init.d/meow-chain"
CHAIN_INIT=/etc/init.d/meow-chain
CHAIN_RC=/etc/rc.d/S99meow-chain
CHAIN_LOCK=/tmp/meow-chain.lock
DB_SRC="$CHAIN_DIR/dropbear/dropbear_rsa_host_key"
DB_DST=/etc/dropbear/dropbear_rsa_host_key

[ -d "$CHAIN_DIR" ] || exit 0

# 1) Restore volatile /etc/init.d and /etc/rc.d symlinks only when drifted.
if [ -f "$CHAIN_INIT_SRC" ]; then
	[ -x "$CHAIN_INIT_SRC" ] || chmod 755 "$CHAIN_INIT_SRC" 2>/dev/null
	if [ "$(readlink "$CHAIN_INIT" 2>/dev/null || true)" != "$CHAIN_INIT_SRC" ]; then
		ln -sfn "$CHAIN_INIT_SRC" "$CHAIN_INIT"
	fi
	if [ "$(readlink "$CHAIN_RC" 2>/dev/null || true)" != "$CHAIN_INIT" ]; then
		mkdir -p /etc/rc.d 2>/dev/null
		ln -sfn "$CHAIN_INIT" "$CHAIN_RC" 2>/dev/null
	fi
fi

# 2) Optional: restore dropbear RSA host key only when missing or drifted.
if [ -f "$DB_SRC" ]; then
	if [ ! -f "$DB_DST" ] || ! cmp -s "$DB_SRC" "$DB_DST" 2>/dev/null; then
		mkdir -p /etc/dropbear 2>/dev/null
		if cp -f "$DB_SRC" "$DB_DST.tmp" 2>/dev/null; then
			chmod 600 "$DB_DST.tmp" 2>/dev/null
			mv -f "$DB_DST.tmp" "$DB_DST" 2>/dev/null || rm -f "$DB_DST.tmp"
		fi
	fi
fi

# 3) Cold-boot start before cron fires: reuse common.sh proc_running (avoids
#    /proc/<pid>/cmdline stderr noise) and share /tmp/meow-chain.lock with check.sh.
for _c in /data/other_vol/homeproxy/lib/common.sh /etc/homeproxy/lib/common.sh /usr/lib/homeproxy/common.sh; do
	[ -f "$_c" ] && { . "$_c"; break; }
done

chain_running() {
	if command -v proc_running >/dev/null 2>&1; then
		proc_running '[m]eow -f .*meow-chain\.yaml'
	else
		(ps ww 2>/dev/null || ps w 2>/dev/null) | grep -q '[m]eow -f .*meow-chain\.yaml'
	fi
}

chain_running && exit 0
[ -x "$CHAIN_INIT" ] || exit 0
if { command exec 9>"$CHAIN_LOCK"; } 2>/dev/null && command -v flock >/dev/null 2>&1; then
	flock -n 9 || exit 0
	# Double-check after acquiring lock in case watchdog/check started it in between.
	chain_running && exit 0
	"$CHAIN_INIT" start 9>&-
else
	"$CHAIN_INIT" start
fi
exit 0
