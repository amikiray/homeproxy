#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only

set -o pipefail

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
RESOURCES_DIR="$BASE_DIR/../root/etc/homeproxy/resources"

TEMP_DIR="$(mktemp -d "$BASE_DIR/.tmp.XXXXXX")"
trap 'rm -rf "$TEMP_DIR"' EXIT

check_list_update() {
	local listtype="$1"
	local listrepo="$2"
	local listref="$3"
	local listname="$4"
	local tag
	tag="$(printf '%s' "$listtype" | tr '[:lower:]' '[:upper:]')"

	local list_info
	list_info="$(gh api "repos/$listrepo/commits?sha=$listref&path=$listname&per_page=1")" || list_info=""
	local list_sha list_ver
	list_sha="$(printf '%s' "$list_info" | jq -r '.[0].sha // empty')"
	list_ver="$(printf '%s' "$list_info" | jq -r '.[0].commit.message // empty' | grep -Eo '[0-9][0-9-]*' | head -n1 | tr -d '-')"
	if [ -z "$list_sha" ] || [ -z "$list_ver" ]; then
		printf '[%s] Failed to get the latest version, please retry later.\n' "$tag"
		return 1
	fi

	local local_list_ver
	local_list_ver="$(cat "$RESOURCES_DIR/$listtype.ver" 2>/dev/null || echo "NOT FOUND")"
	if [ "$local_list_ver" = "$list_ver" ]; then
		printf '[%s] Current version: %s.\n' "$tag" "$list_ver"
		printf '[%s] You are already at the latest version.\n' "$tag"
		return 3
	else
		printf '[%s] Local version: %s, latest version: %s.\n' "$tag" "$local_list_ver" "$list_ver"
	fi

	if ! curl -fsSL "https://raw.githubusercontent.com/$listrepo/$list_sha/$listname" -o "$TEMP_DIR/$listname" || [ ! -s "$TEMP_DIR/$listname" ]; then
		rm -f "$TEMP_DIR/$listname"
		printf '[%s] Update failed.\n' "$tag"
		return 1
	fi

	mv -f "$TEMP_DIR/$listname" "$RESOURCES_DIR/$listtype.${listname##*.}"
	printf '%s\n' "$list_ver" > "$RESOURCES_DIR/$listtype.ver"
	printf '[%s] Successfully updated.\n' "$tag"

	return 0
}

failed=0
run_update() {
	local rc=0
	check_list_update "$@" || rc=$?
	if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
		failed=1
	fi
	return "$rc"
}

run_update "china_ip4" "1715173329/IPCIDR-CHINA" "master" "ipv4.txt"
run_update "china_ip6" "1715173329/IPCIDR-CHINA" "master" "ipv6.txt"
run_update "gfw_list" "Loyalsoldier/v2ray-rules-dat" "release" "gfw.txt"
if run_update "china_list" "Loyalsoldier/v2ray-rules-dat" "release" "direct-list.txt"; then
	sed -i -e 's/^full://' -e '/:/d' "$RESOURCES_DIR/china_list.txt" || failed=1
fi
exit "$failed"
