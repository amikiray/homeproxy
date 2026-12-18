#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Regression test suite for POSIX/ash shell scripts (common.sh, firewall.sh,
# boot_restore.sh, uci-defaults, init.d/homeproxy, CLI, install.sh, CI scripts).
# Run with: dash tests/test_shell_regression.sh

set -u

REPO_ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/hp_sh_test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

PASS=0
FAIL=0

ok()   { PASS=$((PASS + 1)); }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n' "$1" >&2; }

assert_eq() {
	if [ "$1" = "$2" ]; then ok; else fail "$3 (got '$1', expected '$2')"; fi
}

assert_true() {
	if "$@"; then ok; else fail "expected true: $*"; fi
}

assert_false() {
	if "$@"; then fail "expected false: $*"; else ok; fi
}

assert_contains() {
	case "$1" in
		*"$2"*) ok ;;
		*) fail "$3 (missing '$2')" ;;
	esac
}

assert_not_contains() {
	case "$1" in
		*"$2"*) fail "$3 (unexpected '$2')" ;;
		*) ok ;;
	esac
}

# ===========================================================================
# 1. common.sh: bool_on/bool_off, hp_lock_acquire/release, proc_pids, domain list
# ===========================================================================
. "$REPO_ROOT/root/usr/lib/homeproxy/common.sh"

# bool_on / bool_off
for v in 1 true yes on enabled; do assert_true bool_on "$v"; done
for v in 0 false no off disabled "" invalid; do assert_false bool_on "$v"; done
for v in 0 false no off disabled; do assert_true bool_off "$v"; done
for v in 1 true yes on enabled ""; do assert_false bool_off "$v"; done

# hp_lock_acquire / hp_lock_release happy path
LK="$TMP/test.lock.d"
assert_true hp_lock_acquire "$LK" 1 10
assert_eq "$(cat "$LK/pid")" "$$" "lock pid matches self"
assert_true hp_lock_release "$LK"
assert_false test -d "$LK"

# Busy lock owned by live PID cannot be stolen or released by another process
# (must be a separate child shell so $$ != parent PID).
mkdir -p "$LK"
printf '%s\n' "$$" > "$LK/pid"
dash -c '
	. "$1"
	if hp_lock_acquire "$2" 0 10; then exit 1; fi
	hp_lock_release "$2"
	[ -d "$2" ] || exit 2
	[ "$(cat "$2/pid")" = "$3" ] || exit 3
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$LK" "$$"
assert_eq "$?" "0" "other process cannot steal or release live lock"
rm -rf "$LK"

# Fresh lock with NO pid file yet (another writer between mkdir and pid write):
# hp_lock_release MUST NOT delete it, and hp_lock_acquire MUST NOT steal it!
mkdir -p "$LK"
hp_lock_release "$LK"
assert_true test -d "$LK"
assert_false hp_lock_acquire "$LK" 0 60
assert_true test -d "$LK"
rm -rf "$LK"

# Stale lock with dead PID (999999) is reclaimed immediately
mkdir -p "$LK"
printf '999999\n' > "$LK/pid"
assert_true hp_lock_acquire "$LK" 1 60
assert_eq "$(cat "$LK/pid")" "$$" "dead-pid lock reclaimed"
hp_lock_release "$LK"

# Stale lock with pid=0 (kill -0 0 would signal our process group if unchecked):
# aged pid=0 lock is reclaimed via mtime-stale path rather than treated as alive.
mkdir -p "$LK"
printf '0\n' > "$LK/pid"
touch -t 202001010000 "$LK" "$LK/pid"
assert_true hp_lock_acquire "$LK" 1 10
assert_eq "$(cat "$LK/pid")" "$$" "aged pid=0 lock reclaimed"
hp_lock_release "$LK"

# Stale lock with empty pid file older than stale_sec is reclaimed
mkdir -p "$LK"
: > "$LK/pid"
touch -t 202001010000 "$LK" "$LK/pid"
assert_true hp_lock_acquire "$LK" 1 10
assert_eq "$(cat "$LK/pid")" "$$" "aged empty-pid lock reclaimed"
hp_lock_release "$LK"

# pid write failure inside hp_lock_acquire fails and cleans up lockdir
(
	. "$REPO_ROOT/root/usr/lib/homeproxy/common.sh"
	mkdir() { command mkdir "$@" && chmod 0555 "$1"; }
	LK_RO="$TMP/ro.lock.d"
	if hp_lock_acquire "$LK_RO" 0 10 2>/dev/null; then
		chmod 0755 "$LK_RO" 2>/dev/null; rm -rf "$LK_RO"
		exit 1
	fi
	[ ! -d "$LK_RO" ] || { chmod 0755 "$LK_RO" 2>/dev/null; rm -rf "$LK_RO"; exit 2; }
)
assert_eq "$?" "0" "hp_lock_acquire cleans up when pid write fails"

# proc_pids uses `ps ww` fallback (no pgrep in PATH) so >132-col cmdlines match
(
	MOCK_BIN="$TMP/mock_ps_bin"
	mkdir -p "$MOCK_BIN"
	ln -sf "$(command -v awk)" "$MOCK_BIN/awk"
	cat > "$MOCK_BIN/ps" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "ww" ]; then
	printf '  PID USER VSZ STAT COMMAND\n'
	printf '42424 root 100 S    /usr/bin/sh -c 01234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789 # hp-ntp-super\n'
	exit 0
fi
printf '  PID USER VSZ STAT COMMAND\n'
printf '42424 root 100 S    /usr/bin/sh -c 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\n'
EOF
	chmod 755 "$MOCK_BIN/ps"
	PATH="$MOCK_BIN"
	. "$REPO_ROOT/root/usr/lib/homeproxy/common.sh"
	pids=$(proc_pids '# hp-ntp-super')
	[ "$pids" = "42424" ] || exit 1
	proc_running '# hp-ntp-super' || exit 2
)
assert_eq "$?" "0" "proc_pids uses ps ww for >132-col cmdlines"

# domain_list_to_provider strips comments/blanks/CRLF/trailing dots and adds +. to bare domains
printf '  # comment\r\nExample.COM.\r\n+.already.com\nplain.org\n\n' > "$TMP/domains.txt"
domain_list_to_provider "$TMP/domains.txt" "$TMP/domains.yaml"
DOM_OUT=$(cat "$TMP/domains.yaml")
assert_contains "$DOM_OUT" "+.Example.COM" "domain_list_to_provider adds +. to bare domain and strips trailing dot"
assert_contains "$DOM_OUT" "+.already.com" "domain_list_to_provider keeps prefixed domain"
assert_contains "$DOM_OUT" "+.plain.org" "domain_list_to_provider formats plain domain"
assert_not_contains "$DOM_OUT" "# comment" "domain_list_to_provider drops comments"

# ===========================================================================
# 2. firewall.sh: emit_local before wan_proxy, common_port validation,
#    DNS TCP+UDP 53 hijack + gate exempt, IPv6='true', reload without active,
#    reload with lan_proxy_mode=disabled stops NTP responder, line-1 marker
# ===========================================================================
FW_MOCK="$TMP/fw_mock"
mkdir -p "$FW_MOCK/bin" "$FW_MOCK/run" "$FW_MOCK/res"
touch "$FW_MOCK/res/china_ip4.txt" "$FW_MOCK/res/china_ip6.txt"

# Build an isolated PATH without system pgrep so our mock `ps` drives proc_pids.
DASH_BIN=$(command -v dash 2>/dev/null || echo /bin/sh)
for tool in sh awk sed grep tr cat rm mkdir rmdir touch mv cp cut head tail wc sleep date stat dirname basename sort uniq; do
	tpath=$(command -v "$tool" 2>/dev/null) || true
	[ -n "$tpath" ] && ln -sf "$tpath" "$FW_MOCK/bin/$tool"
done

cat > "$FW_MOCK/bin/uci" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "-q" ]; then shift; fi
cmd=${1:-}; shift
case "$cmd" in
	get)
		key=${1:-}
		case "$key" in
			homeproxy.config.enabled) echo "${MOCK_ENABLED:-1}" ;;
			homeproxy.config.routing_mode) echo "${MOCK_RMODE:-bypass_mainland_china}" ;;
			homeproxy.config.proxy_mode) echo "${MOCK_PMODE:-redirect_tproxy}" ;;
			homeproxy.config.ipv6_support) echo "${MOCK_IPV6:-true}" ;;
			homeproxy.config.routing_port) echo "${MOCK_RPORT:-common}" ;;
			homeproxy.config.main_node) echo "${MOCK_MAIN_NODE:-node1}" ;;
			homeproxy.config.main_udp_node) echo "${MOCK_UDP_NODE:-same}" ;;
			homeproxy.control.lan_proxy_mode) echo "${MOCK_LAN_MODE:-only_proxy}" ;;
			homeproxy.control.wan_proxy_ipv4_ips) echo "${MOCK_WAN_PROXY4:-1.1.1.1}" ;;
			homeproxy.control.wan_direct_ipv4_ips) echo "" ;;
			homeproxy.infra.redirect_port) echo "5331" ;;
			homeproxy.infra.dns_port) echo "5333" ;;
			homeproxy.infra.v6_port) echo "5334" ;;
			homeproxy.infra.self_mark) echo "100" ;;
			homeproxy.infra.tproxy_mark) echo "101" ;;
			homeproxy.infra.table_mark) echo "100" ;;
			homeproxy.infra.dns_redirect) echo "1" ;;
			homeproxy.infra.ntp_redirect) echo "${MOCK_NTP:-1}" ;;
			homeproxy.infra.common_port) echo "${MOCK_COMMON_PORT:-80,443,1000:2000,bad,2000:1000,0,65536}" ;;
			homeproxy.server.enabled) echo "0" ;;
			*) echo "" ;;
		esac
		;;
	show)
		exit 0
		;;
esac
EOF
cat > "$FW_MOCK/bin/iptables" <<'EOF'
#!/bin/sh
printf 'iptables %s\n' "$*" >> "$MOCK_LOG"
for a in "$@"; do [ "$a" = "-C" ] && exit 1; done
exit 0
EOF
cat > "$FW_MOCK/bin/ip6tables" <<'EOF'
#!/bin/sh
printf 'ip6tables %s\n' "$*" >> "$MOCK_LOG"
for a in "$@"; do [ "$a" = "-C" ] && exit 1; done
exit 0
EOF
cat > "$FW_MOCK/bin/ipset" <<'EOF'
#!/bin/sh
printf 'ipset %s\n' "$*" >> "$MOCK_LOG"
if [ "${1:-}" = "restore" ]; then cat >> "$MOCK_IPSET_LOG"; fi
exit 0
EOF
cat > "$FW_MOCK/bin/ip" <<'EOF'
#!/bin/sh
case "$*" in
	*"rule del"*) exit 1 ;;
	*"route del"*) exit 1 ;;
	*"-6 addr show"*)
		echo "    inet6 2001:db8:1::1/64 scope global"
		echo "    inet6 2001:db8:2::1/64 scope global" ;;
	*"-4 -o addr show"*)
		echo "2: br-lan    inet 192.168.31.1/24 brd 192.168.31.255 scope global br-lan" ;;
	*"-6 -o addr show"*)
		echo "2: br-lan    inet6 2001:db8:1::1/64 scope global" ;;
esac
exit 0
EOF
cat > "$FW_MOCK/bin/ps" <<'EOF'
#!/bin/sh
printf '  PID USER VSZ STAT COMMAND\n'
if [ -n "${MOCK_NTP_PID:-}" ]; then
	printf '%s root 100 S    sh -c # hp-ntp-super\n' "$MOCK_NTP_PID"
fi
EOF
cat > "$FW_MOCK/bin/lua" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$FW_MOCK/bin/uci" "$FW_MOCK/bin/iptables" "$FW_MOCK/bin/ip6tables" \
	"$FW_MOCK/bin/ipset" "$FW_MOCK/bin/ip" \
	"$FW_MOCK/bin/ps" "$FW_MOCK/bin/lua"

# Check NTP supervisor marker is on line 1 of sh -c
FW_SRC=$(cat "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh")
assert_contains "$FW_SRC" "sh -c '# hp-ntp-super" "NTP supervisor marker on line 1 of sh -c"

# Firewall start: emit_local before wan_proxy, common_port range validation,
# DNS TCP+UDP 53 hijack + nat gate exempt, ipv6_support='true' + multi-prefix
MOCK_LOG="$FW_MOCK/ipt.log"
MOCK_IPSET_LOG="$FW_MOCK/ipset.log"
MOCK_KILL_LOG="$FW_MOCK/kill.log"
: > "$MOCK_LOG"; : > "$MOCK_IPSET_LOG"; : > "$MOCK_KILL_LOG"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" MOCK_KILL_LOG="$MOCK_KILL_LOG" \
	MOCK_NTP="0" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" start >/dev/null 2>&1
assert_eq "$?" "0" "firewall.sh start succeeds"

# Verify local subnets (127.0.0.0/8) are emitted BEFORE wan_proxy4 jump in homeproxy_redir
LINE_LOCAL=$(grep -n 'homeproxy_redir -d 127.0.0.0/8 -j RETURN' "$MOCK_LOG" | head -n1 | cut -d: -f1)
LINE_WPROXY=$(grep -n 'homeproxy_redir -m set --match-set homeproxy_wan_proxy4' "$MOCK_LOG" | head -n1 | cut -d: -f1)
assert_true test -n "$LINE_LOCAL"
assert_true test -n "$LINE_WPROXY"
if [ -n "$LINE_LOCAL" ] && [ -n "$LINE_WPROXY" ]; then
	assert_true test "$LINE_LOCAL" -lt "$LINE_WPROXY"
fi

# Verify common_port accepted 80,443,1000:2000 and rejected 2000:1000, 0, 65536, bad
FW_RULES=$(cat "$MOCK_LOG")
DPORT_LINES=$(grep -- '--dports' "$MOCK_LOG" || true)
assert_contains "$DPORT_LINES" "--dports 80,443,1000:2000" "valid common_port kept"
assert_not_contains "$DPORT_LINES" "2000:1000" "inverted common_port range rejected"
assert_not_contains "$DPORT_LINES" "65536" "out-of-range common_port rejected"

# Verify DNS TCP + UDP 53 hijack (to local dnsmasq :53) AND nat gate --dport 53 RETURN exemption
assert_contains "$FW_RULES" "homeproxy_dns -p udp --dport 53 -j REDIRECT --to-ports 53" "DNS UDP 53 hijacked"
assert_contains "$FW_RULES" "homeproxy_dns -p tcp --dport 53 -j REDIRECT --to-ports 53" "DNS TCP 53 hijacked"
assert_contains "$FW_RULES" "-p tcp --dport 53 -j RETURN" "DNS TCP 53 exempted in nat gate"

# Verify ipv6_support='true' emitted ip6tables rules and both LAN global IPv6 prefixes
assert_contains "$FW_RULES" "ip6tables" "ipv6_support=true enables ip6tables"
assert_contains "$FW_RULES" "2001:db8:1::1/64" "LAN IPv6 prefix 1 emitted"
assert_contains "$FW_RULES" "2001:db8:2::1/64" "LAN IPv6 prefix 2 emitted"

# Verify QUIC (UDP/80,443) is exempted from mangle TPROXY up front and REJECTed in filter/FORWARD (v4+v6)
assert_contains "$FW_RULES" "homeproxy_mangle_lanac -p udp -m multiport --dports 80,443 -j RETURN" "QUIC exempted in mangle gate before TPROXY"
assert_not_contains "$FW_RULES" "homeproxy_mangle -p udp -m multiport --dports 80,443 -j DROP" "old silent mangle DROP removed"
assert_contains "$FW_RULES" "iptables -w 5 -t filter -A homeproxy_quic_act -p udp -j REJECT --reject-with icmp-port-unreachable" "v4 QUIC REJECT with icmp-port-unreachable"
assert_contains "$FW_RULES" "ip6tables -w 5 -t filter -A homeproxy_quic_act -p udp -j REJECT --reject-with icmp6-port-unreachable" "v6 QUIC REJECT with icmp6-port-unreachable"
assert_contains "$FW_RULES" "homeproxy_fwd -m set --match-set homeproxy_wan_proxy4 dst -j homeproxy_quic_act" "wan_proxy4 routed to QUIC REJECT"
assert_contains "$FW_RULES" "iptables -w 5 -t filter -I FORWARD 1 -i br-lan -p udp -m multiport --dports 80,443 -j homeproxy_fwd_lanac" "v4 FORWARD top-of-chain QUIC hook"
assert_contains "$FW_RULES" "ip6tables -w 5 -t filter -I FORWARD 1 -i br-lan -p udp -m multiport --dports 80,443 -j homeproxy_fwd_lanac" "v6 FORWARD top-of-chain QUIC hook"

# Verify TCP-only redirect mode (incl. global routing) installs filter/FORWARD QUIC REJECT
: > "$MOCK_LOG"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" \
	MOCK_PMODE="redirect" MOCK_RMODE="global" MOCK_NTP="0" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" start >/dev/null 2>&1
assert_eq "$?" "0" "firewall.sh start (redirect+global) succeeds"
FW_REDIR_RULES=$(cat "$MOCK_LOG")
assert_contains "$FW_REDIR_RULES" "homeproxy_quic_act -p udp -j REJECT --reject-with icmp-port-unreachable" "redirect+global installs QUIC REJECT"

# Verify UDP-only tproxy mode does NOT reject QUIC or exempt UDP/80,443 from mangle
: > "$MOCK_LOG"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" \
	MOCK_PMODE="tproxy" MOCK_RMODE="bypass_mainland_china" MOCK_NTP="0" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" start >/dev/null 2>&1
assert_eq "$?" "0" "firewall.sh start (UDP-only tproxy) succeeds"
FW_TPROXY_RULES=$(cat "$MOCK_LOG")
assert_not_contains "$FW_TPROXY_RULES" "-A homeproxy_quic_act" "UDP-only tproxy does not install QUIC REJECT"
assert_not_contains "$FW_TPROXY_RULES" "-I FORWARD 1" "UDP-only tproxy does not hook FORWARD for QUIC"
assert_not_contains "$FW_TPROXY_RULES" "homeproxy_mangle_lanac -p udp -m multiport --dports 80,443 -j RETURN" "UDP-only tproxy does not exempt QUIC from mangle"

# Verify stop cleans up new filter chains
: > "$MOCK_LOG"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" stop >/dev/null 2>&1
FW_STOP_RULES=$(cat "$MOCK_LOG")
assert_contains "$FW_STOP_RULES" "-X homeproxy_fwd_lanac" "stop deletes homeproxy_fwd_lanac"
assert_contains "$FW_STOP_RULES" "-X homeproxy_quic_act" "stop deletes homeproxy_quic_act"

# Verify watchdog.sh monitors filter/FORWARD QUIC jump
WD_SRC=$(cat "$REPO_ROOT/root/etc/homeproxy/scripts/watchdog.sh")
assert_contains "$WD_SRC" "homeproxy_fwd_lanac" "watchdog.sh monitors filter/FORWARD QUIC jump"

# Verify reload without firewall.active is a no-op
rm -f "$FW_MOCK/run/firewall.active"
: > "$MOCK_LOG"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" reload >/dev/null 2>&1
assert_eq "$(wc -l < "$MOCK_LOG" | tr -d ' ')" "0" "reload without firewall.active does not touch iptables"

# Verify reload with lan_proxy_mode=disabled stops ntp_responder (kills live child & clears pidfile)
touch "$FW_MOCK/run/firewall.active"
sleep 30 &
FAKE_NTP_PID=$!
printf '%s\n' "$FAKE_NTP_PID" > "$FW_MOCK/run/ntp_responder.pid"
PATH="$FW_MOCK/bin" \
	HP_LIB_DIR="$REPO_ROOT/root/usr/lib/homeproxy" \
	HP_RES_DIR="$FW_MOCK/res" \
	HP_RUN_DIR="$FW_MOCK/run" \
	MOCK_LOG="$MOCK_LOG" MOCK_IPSET_LOG="$MOCK_IPSET_LOG" \
	MOCK_LAN_MODE="disabled" MOCK_NTP="1" MOCK_NTP_PID="$FAKE_NTP_PID" \
	"$DASH_BIN" "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh" reload >/dev/null 2>&1
wait "$FAKE_NTP_PID" 2>/dev/null || true
assert_false kill -0 "$FAKE_NTP_PID" 2>/dev/null
assert_false test -f "$FW_MOCK/run/ntp_responder.pid"

# ===========================================================================
# 3. boot_restore.sh: merge_missing_dir non-clobber & find failure detection
# ===========================================================================
(
	BR_TEST="$TMP/br_fn.sh"
	sed -n '/^merge_missing_dir()/,/^}/p' "$REPO_ROOT/root/etc/homeproxy/scripts/boot_restore.sh" > "$BR_TEST"
	RUN="$TMP/br_run"
	mkdir -p "$RUN" "$TMP/br_src/sub" "$TMP/br_dst/sub"
	echo "from_src" > "$TMP/br_src/only_src.txt"
	echo "src_ver"  > "$TMP/br_src/sub/keep.txt"
	echo "dst_ver"  > "$TMP/br_dst/sub/keep.txt"
	. "$BR_TEST"
	merge_missing_dir "$TMP/br_src" "$TMP/br_dst" || exit 1
	[ "$(cat "$TMP/br_dst/only_src.txt")" = "from_src" ] || exit 2
	[ "$(cat "$TMP/br_dst/sub/keep.txt")" = "dst_ver" ] || exit 3
	# Simulate find failing mid-walk -> merge_missing_dir must return non-zero
	find() { echo "$TMP/br_src/only_src.txt"; return 1; }
	if merge_missing_dir "$TMP/br_src" "$TMP/br_dst"; then exit 4; fi
	for f in "$RUN"/.merge_list.*; do [ ! -e "$f" ] || exit 5; done
)
assert_eq "$?" "0" "boot_restore merge_missing_dir merges cleanly and detects find failure"

BR_SRC=$(cat "$REPO_ROOT/root/etc/homeproxy/scripts/boot_restore.sh")
assert_contains "$BR_SRC" 'readlink /etc/homeproxy' "boot_restore checks readlink before relinking /etc/homeproxy"

# ===========================================================================
# 4. uci-defaults/homeproxy: trap reset after lock release
# ===========================================================================
UD_SRC=$(cat "$REPO_ROOT/root/etc/uci-defaults/homeproxy")
assert_contains "$UD_SRC" 'trap - EXIT TERM INT' "uci-defaults resets traps after lock release"

# ===========================================================================
# 5. init.d/homeproxy & CLI generate: rollback & broken yaml cleanup
# ===========================================================================
INIT_SRC=$(cat "$REPO_ROOT/root/etc/init.d/homeproxy")
assert_contains "$INIT_SRC" 'crc=$?' "init.d captures generate_client.lua exit code"
assert_contains "$INIT_SRC" 'rm -f "$RUN_DIR/meow-c.yaml"' "init.d removes broken meow-c.yaml when cprev=0"

CLI_SRC=$(cat "$REPO_ROOT/root/usr/bin/homeproxy")
assert_contains "$CLI_SRC" 'meow-c.yaml.hp-prev' "CLI generate honors .hp-prev snapshot"
assert_contains "$CLI_SRC" 'rm -f "$RUN_DIR/meow-c.yaml"' "CLI gen_rollback removes broken meow-c.yaml when cprev=0"
assert_contains "$CLI_SRC" 'rm -f "$RUN_DIR/meow-s.yaml"' "CLI gen_rollback removes broken meow-s.yaml when sprev=0"

# ===========================================================================
# 6. install.sh: --rollback without backup, missing SRC, init_rc=2 & cleanup
# ===========================================================================
INST_BIN="$TMP/inst_bin"
mkdir -p "$INST_BIN"
printf '#!/bin/sh\nexit 0\n' > "$INST_BIN/lua"
chmod 755 "$INST_BIN/lua"

ROLL_OUT=$(PATH="$INST_BIN:/usr/bin:/bin" dash "$REPO_ROOT/install.sh" --rollback 2>&1)
ROLL_RC=$?
assert_true test "$ROLL_RC" -ne 0
assert_contains "$ROLL_OUT" "no backup" "install.sh --rollback without backup fails cleanly"

NOSRC_OUT=$(PATH="$INST_BIN:/usr/bin:/bin" dash "$REPO_ROOT/install.sh" "$TMP/does_not_exist" 2>&1)
NOSRC_RC=$?
assert_true test "$NOSRC_RC" -ne 0
assert_contains "$NOSRC_OUT" "source not found" "install.sh missing SRC fails cleanly"

INST_SRC=$(cat "$REPO_ROOT/install.sh")
assert_contains "$INST_SRC" 'init_rc=0' "install.sh captures init.d start exit code"
assert_contains "$INST_SRC" '[ "$init_rc" = 2 ]' "install.sh handles init.d rc=2 without rollback"
assert_contains "$INST_SRC" '[ "$expect_s" = 1 ] && [ -s /var/run/homeproxy/meow-s.yaml ]' "install.sh checks meow-s.yaml non-empty before requiring it"
assert_contains "$INST_SRC" 'rm -f "$MEOW_BACKUP"' "install.sh cleans up MEOW_BACKUP on copy failure"

# ===========================================================================
# 7. .github/build-ipk.sh & .github/update-geodata.sh
# ===========================================================================
BUILD_SRC=$(cat "$REPO_ROOT/.github/build-ipk.sh")
assert_contains "$BUILD_SRC" "CONTROL/postinst\" <<'EOF'" "build-ipk.sh uses single-quoted heredoc for postinst"

GEO_DIR="$TMP/geotest"
mkdir -p "$GEO_DIR/.github" "$GEO_DIR/root/etc/homeproxy/resources" "$GEO_DIR/bin"
cp "$REPO_ROOT/.github/update-geodata.sh" "$GEO_DIR/.github/update-geodata.sh"
for l in china_ip4 china_ip6 gfw_list china_list; do
	printf '20260101\n' > "$GEO_DIR/root/etc/homeproxy/resources/$l.ver"
done
cat > "$GEO_DIR/bin/gh" <<'EOF'
#!/bin/sh
if [ -n "${MOCK_FAIL_PATH:-}" ]; then
	case "$*" in *"$MOCK_FAIL_PATH"*) exit 1 ;; esac
fi
printf '[{"sha":"abc123","commit":{"message":"2026-01-01"}}]\n'
EOF
cat > "$GEO_DIR/bin/jq" <<'EOF'
#!/bin/sh
line=""
IFS= read -r line || true
[ -n "$line" ] || exit 0
case "$*" in
	*sha*) echo "abc123" ;;
	*message*) echo "2026-01-01" ;;
esac
EOF
chmod 755 "$GEO_DIR/bin/gh" "$GEO_DIR/bin/jq"

PATH="$GEO_DIR/bin:/usr/bin:/bin" bash "$GEO_DIR/.github/update-geodata.sh" >/dev/null 2>&1
assert_eq "$?" "0" "update-geodata.sh exits 0 when all lists return rc=3"

PATH="$GEO_DIR/bin:/usr/bin:/bin" MOCK_FAIL_PATH="ipv4.txt" bash "$GEO_DIR/.github/update-geodata.sh" >/dev/null 2>&1
assert_eq "$?" "1" "update-geodata.sh exits 1 when an earlier list fails even if later lists return rc=3"

# ===========================================================================
# 10. custom_config mode & zero-downtime hot_reload_resources
# ===========================================================================
CC_DIR="$TMP/custom_cfg_test"
mkdir -p "$CC_DIR/bin" "$CC_DIR/hp/resources" "$CC_DIR/run" "$CC_DIR/cfg/providers" "$CC_DIR/lib"
printf 'example.com\n' > "$CC_DIR/hp/resources/china_list.txt"
printf 'google.com\n' > "$CC_DIR/hp/resources/gfw_list.txt"
printf '1.0.1.0/24\n' > "$CC_DIR/hp/resources/china_ip4.txt"
printf '2400::/32\n' > "$CC_DIR/hp/resources/china_ip6.txt"
: > "$CC_DIR/hp/resources/direct_list.txt"
printf 'proxies: []\n' > "$CC_DIR/cfg/custom.yaml"
printf 'proxies:\n  - name: a\n' > "$CC_DIR/cfg/providers/sub-a.yaml"
printf 'proxies:\n  - name: b\n' > "$CC_DIR/cfg/providers/sub-b.yml"

cat > "$CC_DIR/bin/uci" <<'EOF'
#!/bin/sh
case "$*" in
	*"config.custom_config"*) [ -n "${MOCK_CUSTOM_CFG:-}" ] && printf '%s\n' "$MOCK_CUSTOM_CFG" ;;
	*"config.routing_mode"*) printf '%s\n' "${MOCK_RMODE:-bypass_mainland_china}" ;;
	*"config.main_node"*) printf '%s\n' "${MOCK_MAIN_NODE:-nil}" ;;
	*"routing.default_outbound"*) printf '%s\n' "${MOCK_DEF_OUT:-nil}" ;;
esac
EOF
chmod 755 "$CC_DIR/bin/uci"

out=$(PATH="$CC_DIR/bin:$PATH" MOCK_CUSTOM_CFG="/data/custom.yaml" MOCK_MAIN_NODE="nil" sh -c '
	. "$1"
	resolve_outbound_node homeproxy
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh")
assert_eq "$out" "custom_config" "resolve_outbound_node returns custom_config when config.custom_config is set"

out=$(PATH="$CC_DIR/bin:$PATH" MOCK_CUSTOM_CFG="" MOCK_MAIN_NODE="nil" sh -c '
	. "$1"
	resolve_outbound_node homeproxy
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh")
assert_eq "$out" "nil" "resolve_outbound_node returns nil when custom_config is empty and main_node is nil"

sh -c '
	. "$1"
	sync_custom_providers "$2" "$3" || exit 1
	sync_rule_files bypass_mainland_china "$4" "$3" || exit 2
	copy_file_private "$2" "$3/meow-c.yaml" || exit 3
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/cfg/custom.yaml" "$CC_DIR/run" "$CC_DIR/hp"
assert_eq "$?" "0" "sync_custom_providers + sync_rule_files + copy_file_private succeed together"
assert_eq "$(test -f "$CC_DIR/run/providers/sub-a.yaml" && test -f "$CC_DIR/run/providers/sub-b.yml" && echo ok)" "ok" "sync_rule_files preserves custom provider yaml/yml files"
assert_eq "$(test -f "$CC_DIR/run/providers/direct_list.txt" && echo ok)" "ok" "sync_rule_files keeps 0-byte direct_list.txt so static custom_config providers do not hit ENOENT"
perm_cfg=$(ls -l "$CC_DIR/run/meow-c.yaml" | awk '{print $1}')
perm_sub=$(ls -l "$CC_DIR/run/providers/sub-a.yaml" | awk '{print $1}')
assert_eq "$perm_cfg" "-rw-------" "copy_file_private creates meow-c.yaml with 0600 permissions"
assert_eq "$perm_sub" "-rw-------" "sync_custom_providers creates provider files with 0600 permissions"

# hot_reload_resources tests with mock curl, ps, and firewall.sh
cat > "$CC_DIR/lib/firewall.sh" <<EOF
#!/bin/sh
printf 'cmd=%s\n' "\$1" > "$CC_DIR/fw_called.txt"
exit 0
EOF
chmod 755 "$CC_DIR/lib/firewall.sh"
touch "$CC_DIR/run/firewall.active"

cat > "$CC_DIR/bin/curl" <<'EOF'
#!/bin/sh
url=""
for a in "$@"; do url="$a"; done
case "$url" in
	*/version) exit 0 ;;
	*/providers/rules/china-domain|*/providers/rules/china-ip4|*/providers/rules/china-ip6)
		if [ "${MOCK_ALL_404:-0}" = "1" ]; then
			printf '404'
		elif [ "${MOCK_PUT_FAIL:-0}" = "1" ]; then
			printf '500'
		else
			printf '204'
		fi
		exit 0 ;;
	*/providers/rules/*)
		printf '404'
		exit 0 ;;
esac
exit 1
EOF
chmod 755 "$CC_DIR/bin/curl"

# gfwlist and proxy_mainland_china must return non-zero (dnsmasq needs restart)
PATH="$CC_DIR/bin:$PATH" HP_LIB_DIR="$CC_DIR/lib" sh -c '
	. "$1"
	proc_running() { return 0; }
	hot_reload_resources gfwlist "$2" "$3"
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/hp" "$CC_DIR/run"
assert_eq "$?" "1" "hot_reload_resources falls back to restart in gfwlist mode"

PATH="$CC_DIR/bin:$PATH" HP_LIB_DIR="$CC_DIR/lib" sh -c '
	. "$1"
	proc_running() { return 0; }
	hot_reload_resources proxy_mainland_china "$2" "$3"
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/hp" "$CC_DIR/run"
assert_eq "$?" "1" "hot_reload_resources falls back to restart in proxy_mainland_china mode"

# bypass_mainland_china succeeds and calls firewall.sh rebuild-cn (0 ms leak window)
rm -f "$CC_DIR/fw_called.txt"
PATH="$CC_DIR/bin:$PATH" HP_LIB_DIR="$CC_DIR/lib" sh -c '
	. "$1"
	proc_running() { return 0; }
	hot_reload_resources bypass_mainland_china "$2" "$3"
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/hp" "$CC_DIR/run"
assert_eq "$?" "0" "hot_reload_resources succeeds in bypass_mainland_china mode"
assert_eq "$(cat "$CC_DIR/fw_called.txt" 2>/dev/null)" "cmd=rebuild-cn" "hot_reload_resources invokes atomic firewall.sh rebuild-cn"

# custom mode with zero matching rule providers must fall back to restart
PATH="$CC_DIR/bin:$PATH" HP_LIB_DIR="$CC_DIR/lib" MOCK_ALL_404=1 sh -c '
	. "$1"
	proc_running() { return 0; }
	hot_reload_resources custom "$2" "$3"
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/hp" "$CC_DIR/run"
assert_eq "$?" "1" "hot_reload_resources falls back to restart in custom mode when 0 rule providers match"

# API 500 on provider PUT must abort and fall back to restart
rm -f "$CC_DIR/fw_called.txt"
PATH="$CC_DIR/bin:$PATH" HP_LIB_DIR="$CC_DIR/lib" MOCK_PUT_FAIL=1 sh -c '
	. "$1"
	proc_running() { return 0; }
	hot_reload_resources bypass_mainland_china "$2" "$3"
' _ "$REPO_ROOT/root/usr/lib/homeproxy/common.sh" "$CC_DIR/hp" "$CC_DIR/run"
assert_eq "$?" "1" "hot_reload_resources aborts on HTTP 500 from rule-provider PUT"
assert_eq "$(test -f "$CC_DIR/fw_called.txt" && echo yes || echo no)" "no" "hot_reload_resources skips firewall rebuild-cn after provider PUT failure"

assert_contains "$(cat "$REPO_ROOT/root/usr/lib/homeproxy/firewall.sh")" "rebuild-cn" "firewall.sh implements atomic rebuild-cn subcommand"
assert_contains "$(cat "$REPO_ROOT/install.sh")" "resolve_outbound_node homeproxy" "install.sh uses resolve_outbound_node for custom_config awareness"
assert_contains "$(cat "$REPO_ROOT/root/etc/init.d/homeproxy")" "sync_custom_providers" "init.d stages custom_config sibling providers"
assert_contains "$(cat "$REPO_ROOT/root/etc/homeproxy/scripts/update_crond.sh")" "custom_config" "update_crond.sh skips UCI subscription sync in custom_config mode"

# ===========================================================================
# Summary
# ===========================================================================
printf 'Shell regression suite: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
