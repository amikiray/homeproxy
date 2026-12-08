#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# homeproxy MiWiFi port -- one-click installer / upgrader (runs ON the router).
#
#   curl -fsSL <URL>/install.sh | sh
#   sh install.sh [SRC] [--force] [--rollback]
#       SRC        local path/dir or URL of a tarball holding the repo root/ tree.
#                  Overrides HP_SRC_URL. Required if no HP_SRC_URL env.
#       --rollback restore the previous install from backup. ONLY for
#                  recovering an interrupted/failed install -- NOT a general
#                  downgrade mechanism (the backup only captures the install
#                  immediately before this one).
#   env: HP_SRC_URL          tarball URL (github release / own host)
#        HP_DOWNLOAD_SHA256  sha256 of the source tarball (verified if set)
#        HP_MEOW_URL         meow tar URL (default: v0.24.0 aarch64 musl;
#                            file:///abs/path also accepted for local push)
#        HP_MEOW_SHA256      sha256 of the meow tarball (verified if set)
#        HP_CONFIRM_TIMEOUT  seconds per verify window before auto-rollback
#                            (default 30). When meow is expected there are TWO
#                            windows: process start, then proxied connectivity
#                            -- worst-case verify time is TIMEOUT x2.
#        HP_INSTALL_SKIP_CONN  1 -> skip the through-proxy connectivity probe
#                              (restores the old process-only verification)
#        HP_PROBE_URL        connectivity probe URL fetched via the mixed port
#                            (default http://www.gstatic.com/generate_204)
#        HP_FORCE_CONFIG     non-empty -> overwrite existing UCI config too
#
# Fresh install and in-place upgrade are both supported. Persistent files live
# on /data/other_vol (ubifs); volatile /etc bits are recreated every boot by
# boot_restore.sh. A failed UPGRADE is auto-rolled back (30s verify window); a
# failed FRESH install is cleaned up to a safe no-proxy state.

set -u

# -- layout ------------------------------------------------------------------
HP_BASE=/data/other_vol/homeproxy
LIB=$HP_BASE/lib
RES=$HP_BASE/resources
SCR=$HP_BASE/scripts
BIN=$HP_BASE/bin
WEB=$HP_BASE/web
INITD_PERSIST=$HP_BASE/init.d
MEOW_DIR=/data/other_vol/bin
MEOW_BIN=$MEOW_DIR/meow
# Optional site-local overrides (persistent, never overwritten by upgrades).
# Set HP_MEOW_HARDLINKS="/path/one/meow:/path/two/meow" here to keep
# companion meow instances hardlinked onto $MEOW_BIN's inode across swaps
# and rollbacks (avoids ~14MB duplicate ubifs copies).
_cli_hardlinks=${HP_MEOW_HARDLINKS:-}
[ -f "$HP_BASE/local.env" ] && . "$HP_BASE/local.env" || true
[ -n "$_cli_hardlinks" ] && HP_MEOW_HARDLINKS=$_cli_hardlinks
BACKUP_TAR=/data/other_vol/.hp_install_backup.tar.gz
BACKUP_META=/data/other_vol/.hp_install_meta.sh
# The meow binary is NOT in BACKUP_TAR (too large for ubifs); keep its
# previous copy on tmpfs for the duration of the install so a failed swap
# can be undone.
MEOW_BACKUP=/tmp/.hp_meow_prev
CONFIRM_FILE=/tmp/hp_install_confirmed
LOG=/var/run/homeproxy/homeproxy.log

MEOW_VER=0.24.0
MEOW_SHA256=""  # If set, meow download is verified against this hash.
# NOTE: the upstream release binary at this URL does NOT include the
# `listener-shadowsocks` feature, so a Shadowsocks SERVER listener will not
# work with it (client side is unaffected). Server(SS) deployments must point
# HP_MEOW_URL at a contract-built artifact (full + listener-shadowsocks) --
# e.g. push a locally built binary/tarball and use file:///abs/path.
MEOW_URL_DEFAULT="https://github.com/meow-rs/meow-rs/releases/download/v${MEOW_VER}/meow-v${MEOW_VER}-aarch64-unknown-linux-musl.tar.gz"
TIMEOUT=${HP_CONFIRM_TIMEOUT:-30}

export PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH
mkdir -p /var/run/homeproxy 2>/dev/null

log() { echo "[hp-install] $*"; }
die() { echo "[hp-install] ERROR: $*" >&2; exit 1; }

# Single-flight: a second concurrent install would race on $WORK/$BACKUP_TAR
# and the in-place file swaps. mkdir is atomic on busybox.
LOCK=/tmp/homeproxy-install.lock
mkdir "$LOCK" 2>/dev/null || die "another install is already running (lock: $LOCK)"
WORK=/tmp/hp_install_src
MEOW_STAGE=/tmp/hp_meow
MUTATED=0
DONE=0
UPGRADE=0
on_exit() {
    rm -rf "$WORK" "$MEOW_STAGE" 2>/dev/null
    if [ "$DONE" = 0 ] && [ "$MUTATED" = 1 ]; then
        if [ "$UPGRADE" = 1 ]; then
            do_rollback
        else
            cleanup_volatile
        fi
    fi
    rmdir "$LOCK" 2>/dev/null
}
trap 'on_exit' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

# fetch <url> <out_file>  (curl preferred, wget fallback)
# Enforces HTTPS-only (C5). Callers verify integrity via verify_checksum (C2).
fetch() {
    url=$1; out=$2
    # Reject non-HTTPS URLs to prevent MITM on cleartext downloads (C5).
    # file:// is the local-push path (e.g. a scp'd meow tarball).
    case "$url" in
        https://*) ;;
        file://*)
            _src=${url#file://}
            [ -f "$_src" ] || die "local file not found: $_src"
            cp -f "$_src" "$out" || die "copy failed: $_src -> $out"
            return 0
            ;;
        *) die "refusing non-HTTPS URL (security policy): $url" ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$out" || die "download failed: $url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$out" "$url" || die "download failed: $url"
    else
        die "neither curl nor wget available"
    fi
}

# Verify a file's SHA256 checksum if HP_DOWNLOAD_SHA256 is set (C2).
# Usage: verify_checksum <file> <expected_sha256_or_empty>
verify_checksum() {
    _file=$1; _expected=$2
    [ -n "$_expected" ] || return 0  # no hash specified — skip
    if ! command -v sha256sum >/dev/null 2>&1; then
        # Fail closed: a caller that supplied a checksum expects the download
        # to be verified -- silently skipping would defeat the MITM check (C2).
        die "sha256sum not available but a checksum was provided -- refusing to install unverified $_file"
    fi
    local actual
    actual=$(sha256sum "$_file" 2>/dev/null | awk '{print $1}')
    [ "$actual" = "$_expected" ] || die "checksum mismatch: expected $_expected, got ${actual:-<empty>}"
}

# List members of a (possibly gzipped) tar archive, one per line.
tar_members() {
    tar -tzf "$1" 2>/dev/null || tar -tf "$1" 2>/dev/null
}

# Safe tar extraction: validates the member LIST before touching the fs (C6).
# The old post-extraction `find "$_dest"` could only ever see paths already
# inside $_dest, so escapes were undetectable -- and symlinks were skipped
# entirely. Here we reject: absolute names, '..' path components, and every
# member that is not a regular file or directory (symlink/hardlink/device/
# fifo), so no entry can point outside $_dest by construction.
# Usage: safe_extract <tarball> <dest_dir>
safe_extract() {
    _tar=$1; _dest=$2
    _names=$(tar_members "$_tar")
    [ -n "$_names" ] || die "cannot list archive (not a tar?): $_tar"
    _bad=$(printf '%s\n' "$_names" | while IFS= read -r _m; do
        case "$_m" in
            /*|../*|*/../*|*/..|..) printf '%s\n' "$_m" ;;
        esac
    done | head -n 3)
    [ -z "$_bad" ] || die "unsafe path in archive: $_bad"
    _links=$(tar -tvzf "$_tar" 2>/dev/null || tar -tvf "$_tar" 2>/dev/null)
    # awk field 1 is the mode string: '-' regular file, 'd' dir are the only
    # member types this installer ships or accepts.
    _bad=$(printf '%s\n' "$_links" | awk '{c=substr($1,1,1)} c!="-" && c!="d" {print; n++} n>=3{exit}')
    [ -z "$_bad" ] || die "unsupported member type in archive (links/devices not allowed): $_bad"
    tar -C "$_dest" -xzf "$_tar" 2>/dev/null || tar -C "$_dest" -xf "$_tar" 2>/dev/null || die "extract failed: $_tar"
}

# -- args --------------------------------------------------------------------
SRC=""
FORCE_CONFIG=""
ROLLBACK=0
for a in "$@"; do
    case "$a" in
        --force) FORCE_CONFIG=1 ;;
        --rollback) ROLLBACK=1 ;;
        --*) die "unknown option: $a" ;;
        *) [ -z "$SRC" ] || die "multiple SRC args"; SRC="$a" ;;
    esac
done
[ -n "$SRC" ] || SRC=${HP_SRC_URL:-}
[ -n "$FORCE_CONFIG" ] || FORCE_CONFIG=${HP_FORCE_CONFIG:-}

# -- prechecks ---------------------------------------------------------------
command -v lua >/dev/null 2>&1 || die "lua not found (homeproxy needs lua 5.1)"
command -v iptables >/dev/null 2>&1 || log "WARN: iptables missing -- tproxy steering will fail"
command -v ipset >/dev/null 2>&1    || log "WARN: ipset missing -- CN bypass will fail"

# -- rollback (restore last backup) -----------------------------------------
do_rollback() {
    log "rolling back to previous install..."
    /etc/init.d/homeproxy stop 2>/dev/null
    /etc/init.d/homeproxy-web stop 2>/dev/null
    sleep 1
    # Selectively remove code/config/symlinks but PRESERVE resources/ (C3):
    # the backup tarball never captured the bulky geodata, so a full rm -rf
    # would leave the router without china_ip4.txt etc. after rollback.
    rm -rf "$LIB" "$SCR" "$WEB" "$INITD_PERSIST" "$BIN"
    rm -f "$HP_BASE/boot_restore.sh" "$HP_BASE/env.sh"
    rm -rf /etc/homeproxy
    rm -f /etc/init.d/homeproxy /etc/init.d/homeproxy-web /etc/profile.d/homeproxy.sh
    if [ -f "$BACKUP_TAR" ] && [ -s "$BACKUP_TAR" ]; then
        tar -C / -xzf "$BACKUP_TAR" 2>/dev/null || log "WARN: backup extraction may have failed."
        log "backup restored from $BACKUP_TAR"
    else
        log "no backup -- clean removal done (fresh install)"
    fi
    # Restore the previous meow binary if this install replaced it.
    restore_meow
    # Pre-initialize vars to avoid set -u abort on partial BACKUP_META (M from review).
    HP_FW_INC=""; HP_FW_PATH=""; HP_WAS_RUNNING="no"
    if [ -f "$BACKUP_META" ]; then
        . "$BACKUP_META" 2>/dev/null || true
        if [ "$HP_FW_INC" = "include" ]; then
            uci -q set firewall.homeproxy=include
            uci -q set firewall.homeproxy.type=script
            uci -q set firewall.homeproxy.path="$HP_FW_PATH"
            uci -q set firewall.homeproxy.reload=1
            uci -q set firewall.homeproxy.enabled=1
        else
            uci -q delete firewall.homeproxy 2>/dev/null
        fi
        uci -q commit firewall 2>/dev/null || log "WARN: uci commit firewall failed."
    else
        uci -q delete firewall.homeproxy 2>/dev/null
        uci -q commit firewall 2>/dev/null
    fi
    /etc/init.d/dnsmasq restart 2>/dev/null
    /etc/init.d/firewall reload 2>/dev/null
    if [ "$HP_WAS_RUNNING" = "yes" ]; then
        /etc/init.d/homeproxy start 2>/dev/null
        /etc/init.d/homeproxy-web start 2>/dev/null
        log "rollback complete, services restarted."
    else
        log "rollback complete (service was not running before)."
    fi
    rm -f "$CONFIRM_FILE" "$BACKUP_META" "$BACKUP_TAR"
}

# Re-pin any companion meow hardlink targets onto $MEOW_BIN's inode
# (configured via colon-separated HP_MEOW_HARDLINKS): cp -f and a cross-device
# mv both give the destination a FRESH inode, which silently breaks existing
# hardlinks. Idempotent; a no-op when unset, MEOW_BIN is absent, or a target's
# parent dir does not exist. A failed ln warns only -- companion drift must
# not fail an otherwise-good install/rollback.
sync_extra_bins() {
    [ -x "$MEOW_BIN" ] && [ -n "${HP_MEOW_HARDLINKS:-}" ] || return 0
    _rest=$HP_MEOW_HARDLINKS
    while [ -n "$_rest" ]; do
        case "$_rest" in
            *:*) _dst=${_rest%%:*}; _rest=${_rest#*:} ;;
            *)   _dst=$_rest; _rest="" ;;
        esac
        case "$_dst" in /*) ;; *) continue ;; esac
        [ -d "${_dst%/*}" ] || continue
        [ "$MEOW_BIN" -ef "$_dst" ] && continue
        ln -f "$MEOW_BIN" "$_dst" \
            && log "meow hardlink restored: $_dst -> $MEOW_BIN" \
            || log "WARN: could not hardlink $_dst (companion binary may drift)"
    done
}

# Restore the pre-install meow binary atomically on the same filesystem.
restore_meow() {
    if [ -f "$MEOW_BACKUP" ]; then
        if cp -f "$MEOW_BACKUP" "$MEOW_BIN.tmp" 2>/dev/null \
            && chmod 755 "$MEOW_BIN.tmp" \
            && mv -f "$MEOW_BIN.tmp" "$MEOW_BIN" 2>/dev/null; then
            log "meow binary restored."
            sync_extra_bins
        else
            rm -f "$MEOW_BIN.tmp" 2>/dev/null
            log "WARN: could not restore meow binary."
        fi
        rm -f "$MEOW_BACKUP"
    fi
}

# remove volatile /etc bits only (keep persistent tree for inspection)
cleanup_volatile() {
    /etc/init.d/homeproxy stop 2>/dev/null
    /etc/init.d/homeproxy-web stop 2>/dev/null
    restore_meow
    rm -f /etc/init.d/homeproxy /etc/init.d/homeproxy-web /etc/profile.d/homeproxy.sh
    rm -rf /etc/homeproxy
    uci -q delete firewall.homeproxy 2>/dev/null; uci -q commit firewall
    sed -i '/homeproxy\/boot_restore.sh/d' /data/auto_start.sh 2>/dev/null
    crontab -l 2>/dev/null | grep -v 'homeproxy/boot_restore.sh' | crontab - 2>/dev/null
    /etc/init.d/dnsmasq restart 2>/dev/null
    /etc/init.d/firewall reload 2>/dev/null
}

if [ "$ROLLBACK" = 1 ]; then
    [ -f "$BACKUP_TAR" ] && [ -s "$BACKUP_TAR" ] \
        || die "no backup found at $BACKUP_TAR -- refusing to destroy current installation"
    do_rollback
    DONE=1
    exit 0
fi

# -- Phase 1: Validate inputs & stage ALL artifacts BEFORE touching live fs --
[ -n "$SRC" ] || die "no source: pass a URL/path arg or set HP_SRC_URL"

rm -rf "$WORK" "$MEOW_STAGE"; mkdir -p "$WORK"
case "$SRC" in
    https://*)
        log "downloading source: $SRC"
        fetch "$SRC" "$WORK/src.tar.gz"
        verify_checksum "$WORK/src.tar.gz" "${HP_DOWNLOAD_SHA256:-}"
        safe_extract "$WORK/src.tar.gz" "$WORK"
        rm -f "$WORK/src.tar.gz"
        ;;
    *)
        if [ -d "$SRC" ]; then
            cp -a "$SRC"/. "$WORK"/ || die "failed to copy source dir: $SRC (tmpfs full?)"
            _l=$(find "$WORK" -type l 2>/dev/null | head -n 1)
            [ -z "$_l" ] || die "source dir contains a symlink, refusing: $_l"
        elif [ -f "$SRC" ]; then
            safe_extract "$SRC" "$WORK"
        else
            die "source not found: $SRC"
        fi
        ;;
esac

ROOT=""
for d in "$WORK" "$WORK"/* "$WORK"/*/*; do
    [ -f "$d/root/usr/lib/homeproxy/homeproxy.lua" ] && { ROOT="$d/root"; break; }
done
[ -n "$ROOT" ] || { [ -f "$WORK/usr/lib/homeproxy/homeproxy.lua" ] && ROOT="$WORK"; }
[ -n "$ROOT" ] || die "could not locate repo root/ tree in archive"
log "source root: $ROOT"

need_meow() {
    meow_cur=""
    if [ -x "$MEOW_BIN" ]; then
        meow_cur=$("$MEOW_BIN" --version 2>/dev/null | sed -n 's/^meow //p' | head -n1)
    elif command -v meow >/dev/null 2>&1; then
        meow_cur=$(meow --version 2>/dev/null | sed -n 's/^meow //p' | head -n1)
    else
        return 0
    fi
    [ -n "${HP_MEOW_URL:-}" ] && return 0
    case "$meow_cur" in
        0.24*) return 1 ;;
    esac
    return 0
}

STAGED_MEOW=""
if need_meow; then
    log "staging meow v${MEOW_VER} (current: ${meow_cur:-none})..."
    mkdir -p "$MEOW_DIR" "$MEOW_STAGE"
    url=${HP_MEOW_URL:-$MEOW_URL_DEFAULT}
    fetch "$url" "$MEOW_STAGE/meow.dl"
    verify_checksum "$MEOW_STAGE/meow.dl" "${HP_MEOW_SHA256:-$MEOW_SHA256}"
    if tar_members "$MEOW_STAGE/meow.dl" >/dev/null 2>&1; then
        safe_extract "$MEOW_STAGE/meow.dl" "$MEOW_STAGE"
        rm -f "$MEOW_STAGE/meow.dl"   # free tmpfs before space check / swap
        STAGED_MEOW=$(find "$MEOW_STAGE" -type f -name meow | head -n1)
        [ -n "$STAGED_MEOW" ] || die "meow binary not found in archive"
    else
        STAGED_MEOW="$MEOW_STAGE/meow.dl"
    fi
    chmod 755 "$STAGED_MEOW"
    "$STAGED_MEOW" --version >/dev/null 2>&1 || die "downloaded meow fails to execute -- keeping existing binary"
    sz=$(wc -c < "$STAGED_MEOW" | tr -d ' ')
    free=$(POSIXLY_CORRECT= df -Pk "$(dirname "$MEOW_BIN")" | awk 'NR==2{print $4}')
    case "$sz" in ''|*[!0-9]*) die "cannot measure size of $STAGED_MEOW" ;; esac
    case "$free" in ''|*[!0-9]*) die "cannot read free space on $(dirname "$MEOW_BIN")" ;; esac
    sz_kb=$(( (sz + 1023) / 1024 ))
    [ "$free" -lt $((sz_kb + 512)) ] && \
        die "not enough space on $(dirname "$MEOW_BIN") for meow ($((sz_kb + 512))KB needed incl. 512KB margin, ${free}KB free)"
fi

# -- Phase 2: Upgrade detection & backup (still zero live mutations) ---------
[ -f "$LIB/generate_client.lua" ] && UPGRADE=1
log "mode: $([ "$UPGRADE" = 1 ] && echo upgrade || echo fresh-install)"

HP_FW_INC=$(uci -q get firewall.homeproxy 2>/dev/null || echo "")
HP_FW_PATH=$(uci -q get firewall.homeproxy.path 2>/dev/null || echo "")
if ps w 2>/dev/null | grep -q '[m]eow -f /var/run/homeproxy/meow-' \
    || ps w 2>/dev/null | grep -q '[s]ing-box run'; then
    HP_WAS_RUNNING=yes
else
    HP_WAS_RUNNING=no
fi

paths=""
for p in /etc/init.d/homeproxy /etc/init.d/homeproxy-web /etc/config/homeproxy \
         /etc/homeproxy \
         "$HP_BASE/lib" "$HP_BASE/scripts" "$HP_BASE/web" "$HP_BASE/init.d" \
         "$HP_BASE/bin" "$HP_BASE/boot_restore.sh" "$HP_BASE/env.sh" \
         /etc/profile.d/homeproxy.sh; do
    [ -e "$p" ] && paths="$paths $p"
done
if [ "$UPGRADE" = 1 ] && [ -n "$paths" ]; then
    tar -C / -czf "$BACKUP_TAR" $paths 2>/dev/null
    if [ $? -ne 0 ] || [ ! -s "$BACKUP_TAR" ]; then
        die "backup failed -- aborting upgrade (disk full?)"
    fi
elif [ -n "$paths" ]; then
    tar -C / -czf "$BACKUP_TAR" $paths 2>/dev/null || tar -C / -czf "$BACKUP_TAR" --no-recursion /dev/null 2>/dev/null || true
else
    tar -C / -czf "$BACKUP_TAR" --no-recursion /dev/null 2>/dev/null || true
fi
cat > "$BACKUP_META.tmp" <<EOF
HP_FW_INC="$HP_FW_INC"
HP_FW_PATH="$HP_FW_PATH"
HP_WAS_RUNNING="$HP_WAS_RUNNING"
EOF
mv "$BACKUP_META.tmp" "$BACKUP_META"
log "backup saved: $BACKUP_TAR"

if [ -n "$STAGED_MEOW" ] && [ -x "$MEOW_BIN" ]; then
    rm -f "$MEOW_BACKUP"
    if ! cp -f "$MEOW_BIN" "$MEOW_BACKUP" 2>/dev/null; then
        rm -f "$MEOW_BACKUP"
        die "meow backup copy to tmpfs failed -- refusing to swap without rollback"
    fi
fi

# -- Phase 3: Arm rollback/cleanup trap and apply changes --------------------
MUTATED=1

if [ -n "$STAGED_MEOW" ]; then
    # Copy onto target filesystem first, smoke-test, then atomic same-FS rename.
    rm -f "$MEOW_BIN.tmp"
    cp -f "$STAGED_MEOW" "$MEOW_BIN.tmp" 2>/dev/null \
        && chmod 755 "$MEOW_BIN.tmp" \
        && "$MEOW_BIN.tmp" --version >/dev/null 2>&1 \
        && mv -f "$MEOW_BIN.tmp" "$MEOW_BIN" \
        || { rm -f "$MEOW_BIN.tmp"; die "failed to install meow binary"; }
    sync_extra_bins
    rm -rf "$MEOW_STAGE"
    log "meow installed: $MEOW_BIN"
fi

# Idempotent heal for companion hardlinks even when meow was not swapped.
sync_extra_bins

# -- generate runtime path overrides (env.sh) -------------------------------
# No deploy-time patching: scripts source /etc/homeproxy/env.sh (-> $HP_BASE
# via the symlink) and fall back to /usr/lib/homeproxy on a standard build.
mkdir -p "$HP_BASE"
# HP_MEOW_BIN records the ACTUAL binary path: the persistent copy this
# installer manages, or a PATH-resolved one (standard-package /usr/bin/meow).
if [ -x "$MEOW_BIN" ]; then
    meow_bin=$MEOW_BIN
else
    meow_bin=$(command -v meow 2>/dev/null || echo "$MEOW_BIN")
fi
log "writing env.sh (persistent path overrides)..."
# Every var is EXPORTED: sourcing shells must pass them to lua children --
# os.getenv("HP_MEOW_BIN") etc. only see exported env, not shell-locals (U8-10).
cat > "$HP_BASE/env.sh.tmp" <<EOF
# generated by install.sh -- MiWiFi persistent layout overrides
export HP_LIB_DIR=$LIB
export HP_RES_DIR=$RES
export HP_BIN_DIR=$BIN
export HP_MEOW_BIN=$meow_bin
export HP_WEBUI_PORT=${HP_WEBUI_PORT:-8910}
EOF
mv "$HP_BASE/env.sh.tmp" "$HP_BASE/env.sh"
chmod 644 "$HP_BASE/env.sh"

# -- lay down files ----------------------------------------------------------
install_file() {  # <src> <dst> <mode> <policy: always|if_missing>
    s=$1; d=$2; m=$3; pol=$4
    if [ "$pol" = "if_missing" ] && [ -e "$d" ] && [ -z "$FORCE_CONFIG" ]; then
        log "  skip $d (exists)"; return 0
    fi
    # Never install a symlink as-is: cp -a would copy the link and the
    # following chmod would then apply to the link TARGET.
    [ ! -L "$s" ] || die "refusing symlink source: $s"
    mkdir -p "$(dirname "$d")"
    # Atomic write: copy to temp then rename (H15) — prevents partial files
    # if interrupted (e.g. SIGPIPE from curl|sh mid-copy).
    cp -a "$s" "$d.tmp" 2>/dev/null || cp "$s" "$d.tmp" || die "copy failed: $s -> $d"
    mv "$d.tmp" "$d" || die "rename failed: $d.tmp -> $d"
    chmod "$m" "$d"
}

log "laying down files..."
# Glob all .lua modules (matches Makefile's *.lua install); any new module
# is auto-deployed without updating a hardcoded list.
for f in "$ROOT"/usr/lib/homeproxy/*.lua; do
    [ -f "$f" ] || continue
    install_file "$f" "$LIB/$(basename "$f")" 644 always
done
# Shell libraries & scripts.
install_file "$ROOT/usr/lib/homeproxy/common.sh" "$LIB/common.sh" 644 always
for f in firewall.sh firewall_include.sh; do
    install_file "$ROOT/usr/lib/homeproxy/$f" "$LIB/$f" 755 always
done
install_file "$ROOT/usr/bin/homeproxy" "$BIN/homeproxy" 755 always
for f in clean_log.sh update_crond.sh update_resources.sh watchdog.sh; do
    install_file "$ROOT/etc/homeproxy/scripts/$f" "$SCR/$f" 755 always
done
install_file "$ROOT/etc/homeproxy/web/index.html" "$WEB/index.html" 644 always
install_file "$ROOT/etc/homeproxy/web/cgi-bin/api" "$WEB/cgi-bin/api" 755 always
install_file "$ROOT/etc/init.d/homeproxy" "$INITD_PERSIST/homeproxy" 755 always
install_file "$ROOT/etc/init.d/homeproxy-web" "$INITD_PERSIST/homeproxy-web" 755 always
install_file "$ROOT/etc/homeproxy/scripts/boot_restore.sh" "$HP_BASE/boot_restore.sh" 755 always
install_file "$ROOT/etc/config/homeproxy" /etc/config/homeproxy 644 if_missing
if [ -d "$ROOT/etc/homeproxy/resources" ]; then
    mkdir -p "$RES"
    for f in "$ROOT"/etc/homeproxy/resources/*; do
        [ -f "$f" ] || continue
        install_file "$f" "$RES/$(basename "$f")" 644 if_missing
    done
fi

# -- volatile /etc bits + boot hooks ----------------------------------------
log "linking volatile /etc bits..."
rm -rf /etc/homeproxy 2>/dev/null
ln -sfn "$HP_BASE" /etc/homeproxy
mkdir -p /etc/init.d /etc/profile.d
ln -sfn "$INITD_PERSIST/homeproxy" /etc/init.d/homeproxy
ln -sfn "$INITD_PERSIST/homeproxy-web" /etc/init.d/homeproxy-web
printf 'export PATH="$PATH:/data/other_vol/bin:/data/other_vol/homeproxy/bin"\n' > /etc/profile.d/homeproxy.sh
if ! grep -q 'homeproxy/boot_restore.sh' /data/auto_start.sh 2>/dev/null; then
    printf '\n# homeproxy auto-restore (LuCI-less MiWiFi port)\n[ -x /data/other_vol/homeproxy/boot_restore.sh ] && /data/other_vol/homeproxy/boot_restore.sh\n' >> /data/auto_start.sh
fi
crontab -l 2>/dev/null | grep -v 'homeproxy/boot_restore.sh' | { cat; echo '*/5 * * * * /data/other_vol/homeproxy/boot_restore.sh'; } | crontab -
# fw3 include (idempotent)
uci -q set firewall.homeproxy=include
uci -q set firewall.homeproxy.type=script
uci -q set firewall.homeproxy.path="$LIB/firewall_include.sh"
uci -q set firewall.homeproxy.reload=1
uci -q set firewall.homeproxy.enabled=1
uci -q commit firewall

# -- migrate + start ---------------------------------------------------------
# Stop first so init.d can't race the migration, then run it under the same
# shared UCI writer lock the cgi/updater/CLI/cron use -- a cron-triggered
# subscription run can still be holding a staged delta right now.
log "stopping services for migration..."
/etc/init.d/homeproxy stop 2>/dev/null
/etc/init.d/homeproxy-web stop 2>/dev/null

log "running config migration..."
. "$LIB/common.sh"
_LK_DIR="/var/run/homeproxy/uci-write.lock.d"
if hp_lock_acquire "$_LK_DIR" 15 120; then
    HP_LUAPATH="$LIB" lua "$LIB/migrate_config.lua" >>"$LOG" 2>&1 || log "WARN: migration rc=$?"
    hp_lock_release "$_LK_DIR"
else
    log "WARN: uci lock busy -- skipped migration (init.d retries on start)"
fi

log "starting services..."
init_rc=0
/etc/init.d/homeproxy start >>"$LOG" 2>&1 || init_rc=$?
/etc/init.d/homeproxy-web start >>"$LOG" 2>&1

# -- verify within TIMEOUT seconds -----------------------------------------
# bool_on / proc_running are already loaded from $LIB/common.sh above.
hp_disabled=0
_en=$(uci -q get homeproxy.config.enabled 2>/dev/null)
if [ -n "$_en" ] && ! bool_on "$_en"; then hp_disabled=1; fi

# Expectations per instance so the stage-1 probe can look for exactly the
# yamls this install should run: expect_c -> meow-c.yaml (an outbound is
# configured), expect_s -> meow-s.yaml (C3 server formula).
expect_c=0; expect_s=0
if [ "$hp_disabled" = 0 ]; then
    # C3: the named `homeproxy.server.enabled` master switch is uci-true
    # OR any `config server` listener section's enabled is uci-true (same
    # sed pipeline as the CLI srv_en probe / firewall.sh apply_fw_pre).
    if bool_on "$(uci -q get homeproxy.server.enabled 2>/dev/null)"; then
        expect_s=1
    else
        for _s in $(uci -q show homeproxy 2>/dev/null | sed -n "s/^homeproxy\.\([^.]*\)=server/\1/p"); do
            bool_on "$(uci -q get "homeproxy.$_s.enabled" 2>/dev/null)" && expect_s=1
        done
    fi
    if [ "$(uci -q get homeproxy.config.routing_mode 2>/dev/null)" = "custom" ]; then
        _o=$(uci -q get homeproxy.routing.default_outbound 2>/dev/null)
    else
        _o=$(uci -q get homeproxy.config.main_node 2>/dev/null)
    fi
    [ -n "$_o" ] && [ "$_o" != "nil" ] && expect_c=1
fi
meow_expected=0
{ [ "$expect_c" = 1 ] || [ "$expect_s" = 1 ]; } && meow_expected=1
# Upgrades: a previously running meow must come back regardless -- unless
# the master switch was explicitly turned off.
[ "$hp_disabled" = 0 ] && [ "$HP_WAS_RUNNING" = "yes" ] && meow_expected=1

# Reconcile with init.d exit code: rc=2 is the defined "nothing runnable"
# no-op (e.g. server.enabled=1 with all listeners quarantined and no client
# node), and rc=0 with a quarantined server leaves meow-s.yaml absent while
# meow-c runs normally. Any other non-zero exit is a hard start failure.
exp_yamls=""
if [ "$init_rc" = 2 ]; then
    log "init.d start returned rc=2 (no runnable client/server instance) -- verifying web UI instead."
    expect_c=0; expect_s=0; meow_expected=0
elif [ "$init_rc" = 0 ]; then
    [ "$expect_c" = 1 ] && exp_yamls="$exp_yamls meow-c.yaml"
    [ "$expect_s" = 1 ] && [ -s /var/run/homeproxy/meow-s.yaml ] && exp_yamls="$exp_yamls meow-s.yaml"
fi

# Stage-2 probe (meow_expected=1 only): an end-to-end fetch through the mixed
# port proves "meow + node + upstream" all work -- a process that starts but
# whose outbound is black must still trigger rollback/cleanup (G10). The URL
# is overridable via HP_PROBE_URL (https:// works too: CONNECT via mixed).
PROBE_URL=${HP_PROBE_URL:-http://www.gstatic.com/generate_204}
mixed_port=$(uci -q get homeproxy.infra.mixed_port 2>/dev/null); mixed_port=${mixed_port:-5330}
# UCI may hold a dirty value (e.g. "abc", "53 30") -- fall back to default.
case "$mixed_port" in ''|*[!0-9]*) mixed_port=5330 ;; esac
conn_probe() {
    command -v curl >/dev/null 2>&1 || return 1
    code=$(curl -s -o /dev/null --max-time 8 -x "http://127.0.0.1:$mixed_port" \
        -w '%{http_code}' "$PROBE_URL" 2>/dev/null) || return 1
    case "$code" in 2[0-9][0-9]|3[0-9][0-9]) return 0 ;; *) return 1 ;; esac
}

ok=0; i=0; fail_reason=""
if [ "$init_rc" != 0 ] && [ "$init_rc" != 2 ]; then
    fail_reason="init.d start failed (rc=$init_rc)"
elif [ "$meow_expected" = 0 ]; then
    log "no node/server configured -- verifying web UI instead of meow..."
    while [ "$i" -lt "$TIMEOUT" ]; do
        if proc_running '[u]httpd.*homeproxy'; then ok=1; break; fi
        sleep 1; i=$((i+1))
    done
    [ "$ok" = 1 ] && log "installed (unconfigured): web UI up, add a node to start proxying."
else
    # Stage 1: wait for ALL expected meow instances (e.g. both meow-c and
    # meow-s when both are enabled) so a failed server does not slip past.
    log "verifying meow start (${TIMEOUT}s)..."
    while [ "$i" -lt "$TIMEOUT" ]; do
        if [ -n "$exp_yamls" ]; then
            _all_up=1
            for _y in $exp_yamls; do
                if ! proc_running "[m]eow -f /var/run/homeproxy/$_y"; then
                    _all_up=0; break
                fi
            done
            [ "$_all_up" = 1 ] && ok=1
        elif proc_running '[m]eow -f /var/run/homeproxy/meow-'; then
            ok=1
        fi
        [ "$ok" = 1 ] && break
        sleep 1; i=$((i+1))
    done
    if [ "$ok" != 1 ]; then
        fail_reason="process never appeared"
    elif [ "$expect_c" != 1 ]; then
        # Pure-server expectation (or a was-running upgrade with no yaml
        # set): meow-s has no mixed port, so process presence is the pass.
        log "meow process up; no client instance expected -- skipping connectivity probe."
    elif [ "${HP_INSTALL_SKIP_CONN:-}" = "1" ]; then
        log "meow process up; HP_INSTALL_SKIP_CONN=1 -- skipping connectivity probe."
    elif ! command -v curl >/dev/null 2>&1; then
        # +curl is in DEPENDS so this should never happen; fail closed
        # rather than silently trusting an unverified outbound.
        log "WARN: curl not found -- connectivity probe impossible."
        ok=0; fail_reason="up but no proxied connectivity (${PROBE_URL})"
    else
        # Stage 2: fresh TIMEOUT window, probe through the mixed port every
        # 2s. A mid-window process death does NOT fail early -- procd may
        # respawn it and the probe can still pass before the window ends.
        # The window is wall-clock (date +%s deadline), NOT iteration-counted:
        # a single conn_probe may take up to --max-time 8s, which must count
        # against the window so worst-case verify stays within TIMEOUT (W5-1).
        log "meow process up -- probing proxied connectivity via 127.0.0.1:$mixed_port (${TIMEOUT}s)..."
        ok=0; end=$(( $(date +%s) + TIMEOUT ))
        while [ "$(date +%s)" -lt "$end" ]; do
            if conn_probe; then ok=1; break; fi
            sleep 2
        done
        [ "$ok" = 1 ] || fail_reason="up but no proxied connectivity (${PROBE_URL})"
    fi
fi

if [ "$ok" = 1 ]; then
    touch "$CONFIRM_FILE"
    rm -f "$BACKUP_TAR" "$BACKUP_META" "$MEOW_BACKUP"
    lip=$(uci -q get network.lan.ipaddr 2>/dev/null | awk '{sub(/\/.*/,"",$1); print $1}')
    [ -n "$lip" ] || lip=192.168.31.1
    if [ "$meow_expected" = 1 ]; then
        log "OK meow running. install/upgrade complete."
    else
        log "OK install complete (proxy starts once a node is configured)."
    fi
    log "  CLI: $BIN/homeproxy"
    log "  Web: http://${lip}:${HP_WEBUI_PORT:-8910}/"
    log "  Log: $LOG (tail -f)"
    DONE=1
    exit 0
fi

if [ -n "$fail_reason" ]; then
    log "FAILED: ${fail_reason}."
elif [ "$meow_expected" = 1 ]; then
    log "FAILED: meow did not start within ${TIMEOUT}s."
else
    log "FAILED: web UI did not come up within ${TIMEOUT}s."
fi
if [ "$UPGRADE" = 1 ]; then
    log "upgrade failed -- auto-rolling back..."
    do_rollback
else
    log "fresh install failed -- cleaning volatile bits (safe no-proxy state)."
    cleanup_volatile
fi
log "see log: $LOG"
DONE=1
exit 1