#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# update-sub.sh — refresh a companion meow file provider on-device.
# Usage:
#   update-sub.sh [profile=subA]             # fetch -> resolve -> verify -> atomic swap -> PUT -> probe
#   update-sub.sh --seed-only [profile=subA] # re-seed public node IPs into homeproxy_wan_direct4 only
# Credentials and per-provider settings live in chmod-600 $DIR/subs.conf
# (env vars SUB_URL/SUB_MANAGED/SUB_API/SUB_FILTER/SUB_PRIORITY_FILE/SUB_DOH still override).
set -u
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

DIR="${CHAIN_DIR:-/data/other_vol/meow-chain}"
CONF_FILE="$DIR/subs.conf"
RESOLVER="$DIR/dot-resolve.lua"
UA="clash.meta"
DRY_RUN="${DRY_RUN:-0}"
FORCE="${FORCE:-0}"
MIN_NODES=5
API_BASE="${CHAIN_API_BASE:-http://127.0.0.1:19091}"
LOCAL_PROXY="${SUB_PROXY:-http://127.0.0.1:12092}"
CHAIN_POOL_A_ENC="${CHAIN_POOL_A_ENC:-PoolA}"
CHAIN_POOL_B_ENC="${CHAIN_POOL_B_ENC:-PoolB}"
CHAIN_MAIN_ENC="${CHAIN_MAIN_ENC:-TransitPool}"
CHAIN_PROBE_ENC="${CHAIN_PROBE_ENC:-http%3A%2F%2F203.0.113.10%3A18999%2F}"

SEED_ONLY=0
if [ "${1:-}" = "--seed-only" ]; then
	SEED_ONLY=1
	shift
fi
PROFILE="${1:-subA}"

# Save caller env overrides before sourcing subs.conf
_O_URL="${SUB_URL:-}"
_O_MANAGED="${SUB_MANAGED:-}"
_O_API="${SUB_API:-}"
_O_FILTER="${SUB_FILTER:-}"
_O_PRIO="${SUB_PRIORITY_FILE:-}"
_O_DOH="${SUB_DOH:-}"

SUB_NAME="$PROFILE"
SUB_ENABLED=1
SUB_URL=""
SUB_MANAGED="$DIR/sub-a.yaml"
SUB_API="$API_BASE/providers/proxies/$PROFILE"
SUB_FILTER=""
SUB_PRIORITY_FILE=""
SUB_GROUP_ENC="$CHAIN_POOL_A_ENC"

if [ -f "$CONF_FILE" ]; then
	# shellcheck disable=SC1090
	. "$CONF_FILE"
fi
[ -n "$_O_URL" ]     && SUB_URL="$_O_URL"
[ -n "$_O_MANAGED" ] && SUB_MANAGED="$_O_MANAGED"
[ -n "$_O_API" ]     && SUB_API="$_O_API"
[ -n "$_O_FILTER" ]  && SUB_FILTER="$_O_FILTER"
[ -n "$_O_PRIO" ]    && SUB_PRIORITY_FILE="$_O_PRIO"
[ -n "$_O_DOH" ]     && SUB_DOH="$_O_DOH"
[ -n "${SUB_DOH:-}" ] && export SUB_DOH

URL="$SUB_URL"
MANAGED="$SUB_MANAGED"
API="$SUB_API"
PRIORITY_FILE="$SUB_PRIORITY_FILE"

log() { printf '%s update-sub[%s]: %s\n' "$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || echo '-')" "$SUB_NAME" "$*"; }

count_lines() {
	_n="$(grep -cE "$1" "$2" 2>/dev/null || true)"
	printf '%s' "${_n:-0}"
}

# Seed ONLY public IPv4 server addresses from $MANAGED into homeproxy_wan_direct4
# (rejects loopback/RFC1918/CGNAT/link-local/multicast/reserved ranges).
seed_ipset() {
	ipset -q list homeproxy_wan_direct4 >/dev/null 2>&1 || return 0
	[ -f "$MANAGED" ] || return 0
	grep -oE '[,{[:space:]][[:space:]]*server:[[:space:]]*["'\'']?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+["'\'']?[[:space:]]*([,#}]|$)' "$MANAGED" | \
		grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u | \
		awk -F. '
			NF == 4 {
				a=$1+0; b=$2+0; c=$3+0; d=$4+0
				if (a<1 || a>223 || b>255 || c>255 || d>255) next
				if (a==10 || a==127) next
				if (a==100 && b>=64 && b<=127) next
				if (a==169 && b==254) next
				if (a==172 && b>=16 && b<=31) next
				if (a==192 && b==168) next
				if (a==198 && (b==18 || b==19)) next
				print $0
			}' | \
		while read -r nip; do
			ipset add -exist homeproxy_wan_direct4 "$nip" 2>/dev/null || true
		done
}

# Trigger immediate group health probe on this provider's pool + top url-test group.
probe_groups() {
	if [ -n "${SUB_GROUP_ENC:-}" ]; then
		curl -sS -o /dev/null --max-time 15 \
			"$API_BASE/group/$SUB_GROUP_ENC/delay?url=$CHAIN_PROBE_ENC&timeout=5000" 2>/dev/null || true
	fi
	curl -sS -o /dev/null --max-time 15 \
		"$API_BASE/group/$CHAIN_MAIN_ENC/delay?url=$CHAIN_PROBE_ENC&timeout=5000" 2>/dev/null || true
}

if [ "$SEED_ONLY" = 1 ]; then
	seed_ipset
	exit 0
fi

if [ "$SUB_ENABLED" != 1 ] && [ "$FORCE" != 1 ]; then
	log "profile disabled in subs.conf — skipping (set FORCE=1 to override)"
	exit 0
fi

if [ -z "$URL" ]; then
	log "SUB_URL empty (missing profile '$PROFILE' in $CONF_FILE?) — aborting"
	exit 1
fi

rollback() {
	if [ ! -f "$MANAGED.prev" ]; then
		log "ALARM: $1 — no $MANAGED.prev to restore"
		return 1
	fi
	if ! mv -f "$MANAGED.prev" "$MANAGED"; then
		log "ALARM: $1 — rollback mv FAILED ($MANAGED left as-is)"
		return 1
	fi
	rcc="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 -X PUT "$API" 2>/dev/null || echo 000)"
	log "ALARM: $1 — restored $MANAGED.prev (re-PUT=${rcc:-000})"
	return 0
}

# Per-provider single-instance guard.
LOCK_FILE="/tmp/meow-update-sub.${SUB_NAME}.lock"
if { command exec 9>"$LOCK_FILE"; } 2>/dev/null && command -v flock >/dev/null 2>&1; then
	flock -n 9 || { log "another instance is running — exit"; exit 0; }
fi

tmp="$(mktemp /tmp/meow-sub.XXXXXX)" || exit 1
trap 'rm -f "$tmp" "$tmp.clean" "$tmp.hdr" "$tmp.proxies" "$tmp.domains" "$tmp.resolved" "$tmp.carry" "$tmp.map" "$tmp.rewritten" "$tmp.quoted" "$tmp.ordered" "$tmp.unres" "$tmp.names" "$MANAGED.new"' EXIT

# Reseed direct-bypass ipset up front (covers unchanged-payload early exit).
seed_ipset

# ---------- 1. fetch (fast local-proxy path, with 120s direct WAN fallback) ----------
fetch_via="direct"
if [ -n "$LOCAL_PROXY" ] && curl -fsSL --connect-timeout 8 --max-time 30 -x "$LOCAL_PROXY" -A "$UA" -D "$tmp.hdr" "$URL" -o "$tmp" 2>/dev/null; then
	fetch_via="proxy"
elif ! curl -fsSL --connect-timeout 15 --max-time 120 --retry 1 --retry-delay 5 -A "$UA" -D "$tmp.hdr" "$URL" -o "$tmp"; then
	log "fetch FAILED (proxy & direct) — keeping $MANAGED"
	exit 1
fi

# Strip optional UTF-8 BOM and CR portably (avoid BusyBox sed \r / \xef pitfalls).
tr -d '\r' < "$tmp" > "$tmp.clean" && mv -f "$tmp.clean" "$tmp"
lua -e '
	local f = io.open(arg[1], "rb"); if not f then return end
	local s = f:read("*a"); f:close()
	if s:sub(1, 3) == "\239\187\191" then
		local o = io.open(arg[1], "wb")
		if o then o:write(s:sub(4)); o:close() end
	end
' "$tmp" 2>/dev/null || true

# ---------- 2. carve top-level proxies: ----------
if ! grep -q '^proxies:' "$tmp"; then
	log "payload lacks top-level proxies: (UA/tier changed?) — keeping $MANAGED"
	exit 1
fi
awk '/^[A-Za-z][A-Za-z0-9_-]*:/ { inprox = ($0 ~ /^proxies:/) } inprox' "$tmp" >"$tmp.proxies"

count="$(count_lines '^[[:space:]]*-[[:space:]]*\{?[[:space:]]*name[[:space:]]*:' "$tmp.proxies")"
if [ "$count" -lt "$MIN_NODES" ]; then
	log "sanity FAILED: node count '$count' < $MIN_NODES — keeping $MANAGED"
	exit 1
fi
prev_count="$(count_lines '^[[:space:]]*-[[:space:]]*\{?[[:space:]]*name[[:space:]]*:' "$MANAGED")"
if [ "${prev_count:-0}" -gt 0 ] && [ "$count" -lt $((prev_count / 2)) ]; then
	log "sanity FAILED: node count '$count' < half of previous $prev_count — keeping $MANAGED"
	exit 1
fi

# ---------- 3. node domains (non-IP server values) ----------
awk '
  {
    if (match($0, /server:[[:space:]]*/)) {
        rest = substr($0, RSTART + RLENGTH)
        if (match(rest, /^[^,}]*/)) value = substr(rest, 1, RLENGTH)
        else value = rest
        sub(/[[:space:]]+$/, "", value)
        gsub(/["'\'']/, "", value)
        if (value != "" && value !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && value !~ /:/) print value
    }
  }' "$tmp.proxies" | sort -u >"$tmp.domains"
domain_total="$(count_lines '.' "$tmp.domains")"

: >"$tmp.resolved"
if [ -s "$tmp.domains" ]; then
	res_rc=0
	lua "$RESOLVER" "$tmp.domains" >"$tmp.resolved" || res_rc=$?
	if [ "$res_rc" -ne 0 ]; then
		log "warn: dot-resolve exited rc=$res_rc (will fall back to carried pins)"
	fi
fi
resolved="$(count_lines '.' "$tmp.resolved")"

# ---------- 4. merge fresh pins + pins carried from previous file ----------
awk '
  {
    ip = ""; domain = ""
    if (match($0, /server:[[:space:]]*["'\'']?[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+["'\'']?/)) {
        ip = substr($0, RSTART, RLENGTH)
        sub(/^server:[[:space:]]*/, "", ip)
        gsub(/["'\'']/, "", ip)
    }
    if (match($0, /#[[:space:]]*[^ \t]+[[:space:]]*$/)) {
        domain = substr($0, RSTART + 1)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", domain)
    }
    if (ip != "" && domain != "") print domain " " ip
  }' "$MANAGED" 2>/dev/null >"$tmp.carry" || : >"$tmp.carry"
awk 'NR == FNR { have[$1] = 1; print; next } !($1 in have)' \
	"$tmp.resolved" "$tmp.carry" >"$tmp.map"

# ---------- 5. rewrite to `server: <ip> ... # <domain>` ----------
awk -v uf="$tmp.unres" '
  NR == FNR { map[$1] = $2; next }
  {
    line = $0
    if (match(line, /server:[[:space:]]*/)) {
        head = substr(line, 1, RSTART + RLENGTH - 1)
        rest = substr(line, RSTART + RLENGTH)
        if (match(rest, /^[^,}]*/)) { value = substr(rest, 1, RLENGTH); tail = substr(rest, RLENGTH + 1) }
        else { value = rest; tail = "" }
        clean = value
        sub(/[[:space:]]+$/, "", clean)
        gsub(/["'\'']/, "", clean)
        if (clean != "" && clean !~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && clean !~ /:/) {
            if (clean in map) {
                print head map[clean] tail "   # " clean
                next
            }
            print clean >> uf
        }
    }
    print line
  }' "$tmp.map" "$tmp.proxies" >"$tmp.rewritten"

# ---------- 5b. optional priority reorder (per-provider) ----------
PRIORITY_NODES=""
if [ -n "$PRIORITY_FILE" ] && [ -f "$PRIORITY_FILE" ]; then
	PRIORITY_NODES="$(awk 'NF && $1 !~ /^#/ { printf "%s%s", sep, $1; sep = " " }' "$PRIORITY_FILE")"
fi
if [ -n "$PRIORITY_NODES" ]; then
	if grep -qE '^[[:space:]]*-[[:space:]]*name[[:space:]]*:' "$tmp.proxies"; then
		log "block-style node lines in payload — skipping priority reorder"
	else
		awk -v want="$PRIORITY_NODES" '
		  BEGIN { n = split(want, W, " "); for (i = 1; i <= n; i++) ord[W[i]] = 1 }
		  {
		    line[NR] = $0
		    nm = ""
		    if (match($0, /name:[[:space:]]*/)) {
		        s = substr($0, RSTART + RLENGTH)
		        e = length(s) + 1
		        p = index(s, ","); if (p > 0 && p < e) e = p
		        q = index(s, "}"); if (q > 0 && q < e) e = q
		        nm = substr(s, 1, e - 1)
		        gsub(/^[[:space:]]+|[[:space:]]+$/, "", nm)
		    }
		    if (nm != "" && (nm in ord) && !(nm in where)) {
		        if (anchor == 0) anchor = NR
		        prio[NR] = 1
		        where[nm] = NR
		    }
		  }
		  END {
		    if (anchor == 0) { for (i = 1; i <= NR; i++) print line[i]; exit }
		    for (i = 1; i < anchor; i++) print line[i]
		    for (j = 1; j <= n; j++) if (W[j] in where) print line[where[W[j]]]
		    for (i = anchor; i <= NR; i++) if (!(i in prio)) print line[i]
		  }' "$tmp.rewritten" >"$tmp.ordered"
		mv -f "$tmp.ordered" "$tmp.rewritten"
	fi
fi

unresolved=0
if [ -s "$tmp.unres" ]; then
	unresolved="$(sort -u "$tmp.unres" | wc -l | tr -d ' ')"
fi

# ---------- 6. structural + coverage verify ----------
rewritten_names="$(count_lines '^[[:space:]]*-[[:space:]]*\{?[[:space:]]*name[[:space:]]*:' "$tmp.rewritten")"
rewritten_servers="$(grep -oE '(^|[{,[:space:]])server:[[:space:]]*' "$tmp.rewritten" | wc -l | tr -d ' ')"
pinned="$(count_lines 'server:[[:space:]]*["'\'']?[-0-9.]+["'\'']?[[:space:]]*([,}]|#|$)' "$tmp.rewritten")"
verify_failed=""
[ "$rewritten_names" = "$count" ] || verify_failed="name entries $rewritten_names != $count"
[ "$rewritten_servers" = "$count" ] || verify_failed="server entries $rewritten_servers != $count"
if [ "$domain_total" = 0 ]; then
	[ "$pinned" = "$count" ] || verify_failed="payload had no domains but only $pinned/$count servers are IPs"
else
	[ "$pinned" -ge 1 ] || verify_failed="$domain_total domains yet zero pinned IPs (rewrite missed the format?)"
fi
if [ -n "$PRIORITY_NODES" ]; then
	prev_line=0
	for node in $PRIORITY_NODES; do
		ln="$(grep -nF "name: $node" "$tmp.rewritten" | head -1 | cut -d: -f1)"
		[ -z "$ln" ] && continue
		if [ "$ln" -lt "$prev_line" ]; then
			verify_failed="priority order broken: '$node' at line $ln before earlier priority line $prev_line"
			break
		fi
		prev_line="$ln"
	done
fi
if [ -n "$verify_failed" ]; then
	log "verify FAILED: $verify_failed — keeping $MANAGED"
	exit 1
fi
if [ "$unresolved" -gt 0 ]; then
	log "warn: $unresolved domains unresolved (carried old IP or kept domain)"
fi

# Extract unquoted node names (quote-aware for commas inside '...'/"...") BEFORE §6b
# so post-PUT reconcile computes the exact filter-aware expected proxy count.
awk '
  /^[[:space:]]*-[[:space:]]*\{?[[:space:]]*name[[:space:]]*:/ {
    if (match($0, /name[[:space:]]*:[[:space:]]*/)) {
        s = substr($0, RSTART + RLENGTH)
        nm = ""
        if (s ~ /^["'\'']/) {
            q = substr(s, 1, 1); i = 2; n = length(s)
            while (i <= n) {
                c = substr(s, i, 1)
                if (q == "\"" && c == "\\") { nm = nm substr(s, i + 1, 1); i += 2; continue }
                if (c == q) {
                    if (q == "'"'"'" && substr(s, i + 1, 1) == q) { nm = nm q; i += 2; continue }
                    break
                }
                nm = nm c; i++
            }
        } else if ($0 ~ /^[[:space:]]*-[[:space:]]*\{/) {
            e = length(s) + 1
            p = index(s, ","); if (p > 0 && p < e) e = p
            q = index(s, "}"); if (q > 0 && q < e) e = q
            nm = substr(s, 1, e - 1)
        } else {
            nm = s
            sub(/[[:space:]]+#.*$/, "", nm)
        }
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", nm)
        if (nm != "") print nm
    }
  }' "$tmp.rewritten" >"$tmp.names"

if [ -n "$SUB_FILTER" ]; then
	# Use -e so leading-hyphen filters (e.g. '-([01]|2)x$') are never parsed as grep flags.
	expected_parsed="$(grep -cE -e "$SUB_FILTER" "$tmp.names" 2>/dev/null || true)"
	expected_parsed="${expected_parsed:-0}"
else
	expected_parsed="$count"
fi

# ---------- 6b. saphyr-safe scalar quoting ----------
awk '
function quoteval(v,   j, ch, e) {
  if (index(v, "'"'"'") == 0) return "'"'"'" v "'"'"'"
  e = ""
  for (j = 1; j <= length(v); j++) {
    ch = substr(v, j, 1)
    if (ch == "\\" || ch == "\"") e = e "\\"
    e = e ch
  }
  return "\"" e "\""
}
{
  line = $0; out = ""
  while (match(line, /(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)(password|psk|uuid|username|name|short-id|public-key)[[:space:]]*:[[:space:]]*/)) {
    flow = (substr(line, RSTART, 1) ~ /[{,]/)
    sep = (substr(line, RSTART + RLENGTH - 1, 1) == ":") ? " " : ""
    out = out substr(line, 1, RSTART + RLENGTH - 1)
    line = substr(line, RSTART + RLENGTH)
    if (line ~ /^["'"'"']/) {
      q = substr(line, 1, 1); i = 2; n = length(line)
      while (i <= n) {
        c = substr(line, i, 1)
        if (c == "\\") { i += 2; continue }
        if (c == q) {
          if (q == "'"'"'" && substr(line, i + 1, 1) == q) { i += 2; continue }
          break
        }
        i++
      }
      if (i > n) i = n
      out = out sep substr(line, 1, i)
      line = substr(line, i + 1)
      if (flow) continue
      out = out line; line = ""
      continue
    }
    if (flow) {
      if (match(line, /^[^,}]*/)) { val = substr(line, 1, RLENGTH); line = substr(line, RLENGTH + 1) }
      else { val = ""; line = "" }
      sub(/[[:space:]]+$/, "", val)
      out = out sep quoteval(val)
      continue
    }
    cmt = ""
    if (match(line, /[[:space:]]+#/)) { cmt = substr(line, RSTART); val = substr(line, 1, RSTART - 1) }
    else if (line ~ /^#/) { cmt = " " line; val = "" }
    else val = line
    sub(/[[:space:]]+$/, "", val)
    out = out sep quoteval(val) cmt
    line = ""
  }
  print out line
}' "$tmp.rewritten" > "$tmp.quoted" && mv -f "$tmp.quoted" "$tmp.rewritten"

# ---------- 7. publish ----------
if cmp -s "$tmp.rewritten" "$MANAGED"; then
	log "unchanged via $fetch_via (nodes $count, expected_active $expected_parsed, domains $domain_total, unresolved $unresolved)"
	exit 0
fi

if [ "$DRY_RUN" = 1 ]; then
	if cp -f "$tmp.rewritten" "$MANAGED.dryrun" && chmod 600 "$MANAGED.dryrun"; then
		log "DRY_RUN via $fetch_via: nodes $count (expected_active $expected_parsed), domains $domain_total/$resolved resolved -> $MANAGED.dryrun"
		exit 0
	fi
	rm -f "$MANAGED.dryrun"
	log "DRY_RUN write FAILED"
	exit 1
fi

if [ -f "$MANAGED" ]; then
	if ! cp -f "$MANAGED" "$MANAGED.prev" || ! chmod 600 "$MANAGED.prev"; then
		rm -f "$MANAGED.prev"
		log "backup FAILED ($MANAGED.prev) — refusing to overwrite without rollback"
		exit 1
	fi
fi
if ! cp "$tmp.rewritten" "$MANAGED.new" || ! chmod 600 "$MANAGED.new" || ! mv -f "$MANAGED.new" "$MANAGED"; then
	log "write FAILED (cannot stage/replace $MANAGED) — keeping old file"
	rm -f "$MANAGED.new"
	exit 1
fi

code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 30 -X PUT "$API" 2>/dev/null || echo 000)"
case "$code" in
	2*)
		log "updated via $fetch_via (nodes $count, domains $domain_total/$resolved resolved, unresolved $unresolved; provider refresh=$code)"
		# ---------- 7b. exact JSON post-PUT reconcile (filter-aware) ----------
		sleep 1
		parsed="$(curl -sS --max-time 15 "$API" 2>/dev/null | lua -e '
			local ok, j = pcall(require("luci.json").decode, io.read("*a") or "")
			if ok and type(j) == "table" and type(j.proxies) == "table" then
				io.write(tostring(#j.proxies))
			else
				io.write("-1")
			end
		' 2>/dev/null || echo -1)"
		case "$parsed" in ''|*[!0-9]*) parsed=-1 ;; esac
		if [ "$parsed" -ne "$expected_parsed" ] || [ "$parsed" -lt "$MIN_NODES" ]; then
			rollback "$SUB_NAME parsed $parsed/$expected_parsed (raw $count) — mismatch or silent node drop"
			exit 1
		fi
		# ---------- 7c. re-seed direct bypass ipset & force fresh health probe ----------
		seed_ipset
		probe_groups
		log "reconciled ($SUB_NAME active $parsed/$expected_parsed), ipset reseeded, group health probed"
		;;
	*)
		rollback "file swapped but PUT refresh FAILED (code=$code)"
		exit 1
		;;
esac
