#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# HomeProxy resource list updater (MiWiFi port; uses lua+luci.json instead of
# jsonfilter which is unavailable on stock MiWiFi).

set -u

NAME="homeproxy"

# Load env.sh and common.sh BEFORE any mkdir so we resolve persistent
# HP_RES_DIR even during an early-boot race before /etc/homeproxy exists.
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
unset _hp_self _hp_e _hp_c
command -v hp_lock_acquire >/dev/null 2>&1 || { echo "homeproxy: fatal: common.sh not found" >&2; exit 1; }

RESOURCES_DIR="${HP_RES_DIR:-/etc/$NAME/resources}"
RUN_DIR="/var/run/$NAME"
LOG_PATH="$RUN_DIR/$NAME.log"
mkdir -p "$RESOURCES_DIR" "$RUN_DIR"

log() {
    printf '%s %s\n' "$(date "+%Y-%m-%d %H:%M:%S")" "$*" >> "$LOG_PATH" 2>/dev/null
}

to_upper() { printf '%s' "$1" | tr 'a-z' 'A-Z'; }

# update_via_proxy: FAIL-CLOSED like update_subscriptions.lua's via_proxy path.
PROXY=""
PROXY_NOTE=""
if bool_on "$(uci -q get "$NAME.subscription.update_via_proxy" 2>/dev/null)"; then
    mixed_port=$(uci -q get "$NAME.infra.mixed_port" 2>/dev/null); mixed_port=${mixed_port:-5330}
    case "$mixed_port" in ''|*[!0-9]*) mixed_port=5330 ;; esac
    PROXY="http://127.0.0.1:$mixed_port"
    PROXY_NOTE=" (via proxy 127.0.0.1:$mixed_port)"
fi

# HTTPS fetch. Prefer curl (BusyBox wget lacks TLS on MiWiFi); fallback to wget.
fetch_url() {
    # $1=url [$2=extra header]
    if command -v curl >/dev/null 2>&1; then
        if [ -n "${2:-}" ]; then
            curl -fsSL --connect-timeout 10 --max-time 60 ${PROXY:+-x "$PROXY"} -H "$2" "$1" 2>/dev/null
        else
            curl -fsSL --connect-timeout 10 --max-time 60 ${PROXY:+-x "$PROXY"} "$1" 2>/dev/null
        fi
    elif [ -n "$PROXY" ]; then
        if [ -n "${2:-}" ]; then
            http_proxy="$PROXY" https_proxy="$PROXY" wget --timeout=30 -q --header="$2" -O- "$1" 2>/dev/null
        else
            http_proxy="$PROXY" https_proxy="$PROXY" wget --timeout=30 -q -O- "$1" 2>/dev/null
        fi
    elif [ -n "${2:-}" ]; then
        wget --timeout=30 -q --header="$2" -O- "$1" 2>/dev/null
    else
        wget --timeout=30 -q -O- "$1" 2>/dev/null
    fi
}

# Parse GitHub commits API json with the on-device lua + luci.json.
parse_verinfo() {
    lua -e '
local ok, m = pcall(require, "luci.json")
if not ok then m = require("luci.jsonc") end
local decode = m.decode or function(s) return m.parse(s) end
local body = io.read("*a") or ""
local dok, j = pcall(decode, body)
if not dok or type(j) ~= "table" or type(j[1]) ~= "table" then
	io.write("\n\n")
	return
end
local item = j[1]
local msg = (type(item.commit) == "table" and type(item.commit.message) == "string") and item.commit.message or ""
local ver = (msg:match("%d[%d%-]*") or ""):gsub("-", "")
io.write((type(item.sha) == "string" and item.sha or "") .. "\n" .. ver .. "\n")
' 2>/dev/null
}

HP_RES_LOCKDIR=""
HP_RES_TMPFILES=""
res_cleanup() {
    local f
    for f in $HP_RES_TMPFILES; do
        [ -n "$f" ] && rm -f "$f" 2>/dev/null
    done
    if [ -n "$HP_RES_LOCKDIR" ]; then
        hp_lock_release "$HP_RES_LOCKDIR"
        HP_RES_LOCKDIR=""
    fi
}

check_list_update() {
    local listtype="$1"
    local listrepo="$2"
    local listref="$3"
    local listname="$4"
    local lockdir="$RUN_DIR/update_resources-$listtype.lock.d"
    local github_token auth_hdr
    github_token="$(uci -q get homeproxy.config.github_token 2>/dev/null)"
    auth_hdr=""
    [ -z "$github_token" ] || auth_hdr="Authorization: Bearer $github_token"

    # Single-flight per list type via mkdir lock (no FD to leak into init.d restart).
    if ! hp_lock_acquire "$lockdir" 0 300; then
        log "[$(to_upper "$listtype")] A task is already running."
        return 2
    fi
    HP_RES_LOCKDIR="$lockdir"
    trap 'res_cleanup' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT

    local list_info verfile="$RUN_DIR/.verinfo_${listtype}.$$"
    HP_RES_TMPFILES="$verfile"
    list_info="$(fetch_url "https://api.github.com/repos/$listrepo/commits?sha=$listref&path=$listname&per_page=1" "$auth_hdr")"
    [ -n "$list_info" ] || list_info="[]"
    printf '%s' "$list_info" | parse_verinfo > "$verfile"
    local list_sha="" list_ver=""
    { read -r list_sha; read -r list_ver; } < "$verfile"
    rm -f "$verfile"

    if [ -z "$list_sha" ] || [ -z "$list_ver" ]; then
        log "[$(to_upper "$listtype")] Failed to get the latest version$PROXY_NOTE, please retry later."
        return 1
    fi

    local local_list_ver
    local_list_ver="$(cat "$RESOURCES_DIR/$listtype.ver" 2>/dev/null || echo NOT_FOUND)"
    if [ "$local_list_ver" = "$list_ver" ]; then
        log "[$(to_upper "$listtype")] Current version: $list_ver. Already up to date."
        return 3
    fi
    log "[$(to_upper "$listtype")] Local version: $local_list_ver, latest: $list_ver."

    # Stage inside $RESOURCES_DIR so the final mv is an atomic same-FS rename.
    local stage="$RESOURCES_DIR/.$listtype.dl.$$"
    local norm="$RESOURCES_DIR/.$listtype.norm.$$"
    local vertmp="$RESOURCES_DIR/.$listtype.ver.$$"
    HP_RES_TMPFILES="$stage $norm $vertmp"

    if ! fetch_url "https://fastly.jsdelivr.net/gh/$listrepo@$list_sha/$listname" > "$stage" || [ ! -s "$stage" ]; then
        rm -f "$stage"
        log "[$(to_upper "$listtype")] Update failed$PROXY_NOTE."
        return 1
    fi

    local src="$stage"
    if [ "$listtype" = "china_list" ]; then
        if ! sed -e 's/^full://' -e '/:/d' "$stage" > "$norm" || [ ! -s "$norm" ]; then
            rm -f "$stage" "$norm"
            log "[$(to_upper "$listtype")] Update failed: normalization produced empty output."
            return 1
        fi
        rm -f "$stage"
        src="$norm"
    fi
    chmod 0644 "$src" 2>/dev/null || true
    if ! mv -f "$src" "$RESOURCES_DIR/$listtype.${listname##*.}"; then
        rm -f "$src"
        log "[$(to_upper "$listtype")] Update failed: could not install the list."
        return 1
    fi
    if ! { printf '%s\n' "$list_ver" > "$vertmp" && chmod 0644 "$vertmp" 2>/dev/null && mv -f "$vertmp" "$RESOURCES_DIR/$listtype.ver"; }; then
        rm -f "$vertmp"
        log "[$(to_upper "$listtype")] WARNING: version file write failed; the update will be retried next run."
    fi
    log "[$(to_upper "$listtype")] Successfully updated."

    # Allow batch callers (CLI `update-resources all`, update_crond.sh) to
    # coalesce reloads into a single action at the end. Prefer zero-downtime
    # API + ipset hot reload when supported; fall back to a service restart.
    if [ "${HP_NO_RESTART:-0}" != "1" ] && proc_running "[m]eow -f $RUN_DIR/meow-"; then
        if hot_reload_resources "" "" "$RUN_DIR"; then
            log "[$(to_upper "$listtype")] Hot-reloaded rule providers and ipsets (no restart)."
        else
            local _init
            _init=$(resolve_init "/etc/init.d/$NAME:/data/other_vol/homeproxy/init.d/$NAME") || _init="/etc/init.d/$NAME"
            "$_init" restart >/dev/null 2>&1 && \
                log "[$(to_upper "$listtype")] Service restarted to apply new resources."
        fi
    fi
    return 0
}

case "${1:-}" in
"china_ip4")
    check_list_update "$1" "1715173329/IPCIDR-CHINA" "master" "ipv4.txt"
    ;;
"china_ip6")
    check_list_update "$1" "1715173329/IPCIDR-CHINA" "master" "ipv6.txt"
    ;;
"gfw_list")
    check_list_update "$1" "Loyalsoldier/v2ray-rules-dat" "release" "gfw.txt"
    ;;
"china_list")
    check_list_update "$1" "Loyalsoldier/v2ray-rules-dat" "release" "direct-list.txt"
    ;;
*)
    printf 'Usage: %s <china_ip4|china_ip6|gfw_list|china_list>\n' "$0"
    exit 1
    ;;
esac
