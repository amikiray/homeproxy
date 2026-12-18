#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# HomeProxy cron job: refresh resource lists and subscriptions.

set -u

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

SCRIPTS_DIR="${HP_DIR:-/etc/homeproxy}/scripts"
LUA_DIR="${HP_LIB_DIR:-/usr/lib/homeproxy}"
export HP_LUAPATH="$LUA_DIR"
RUN_DIR="/var/run/homeproxy"

# Coalesce resource updates into one hot reload (or service restart fallback).
res_updated=0
for i in china_ip4 china_ip6 gfw_list china_list; do
    HP_NO_RESTART=1 "$SCRIPTS_DIR/update_resources.sh" "$i"
    [ "$?" = "0" ] && res_updated=1
done
if [ "$res_updated" = "1" ] && proc_running "[m]eow -f $RUN_DIR/meow-"; then
    if ! hot_reload_resources "" "" "$RUN_DIR"; then
        _init=$(resolve_init "/etc/init.d/homeproxy:/data/other_vol/homeproxy/init.d/homeproxy") && \
            "$_init" restart >/dev/null 2>&1
    fi
fi

# Custom-config deployments manage external proxy-providers outside UCI.
if [ -n "$(uci -q get homeproxy.config.custom_config 2>/dev/null)" ]; then
    exit 0
fi

# Node-name migration must run before the updater under the shared UCI lock.
LK_DIR="$RUN_DIR/uci-write.lock.d"
if hp_lock_acquire "$LK_DIR" 15 120; then
    trap 'hp_lock_release "$LK_DIR"' EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    lua "$LUA_DIR/migrate_config.lua" 2>/dev/null
    hp_lock_release "$LK_DIR"
    trap - EXIT TERM INT
fi
lua "$LUA_DIR/update_subscriptions.lua"
