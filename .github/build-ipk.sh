#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copyright (C) 2023 Tianling Shen <cnsztl@immortalwrt.org>

set -o errexit
set -o pipefail

PKG_MGR="${1:-apk}"
RELEASE_TYPE="${2:-snapshot}"

export PKG_SOURCE_DATE_EPOCH="$(date "+%s")"
export SOURCE_DATE_EPOCH="$PKG_SOURCE_DATE_EPOCH"

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
PKG_DIR="$BASE_DIR/.."

get_mk_value() {
	awk -F "$1:=" 'NF>1 {print $2; exit}' "$PKG_DIR/Makefile" | xargs
}

# Extract DEPENDS and conffiles directly from Makefile (single source of truth).
extract_depends_clean() {
	awk '
		/^[[:space:]]*DEPENDS:=/ { in_dep=1; sub(/^[[:space:]]*DEPENDS:=/, "") }
		in_dep {
			cont = ($0 ~ /\\[[:space:]]*$/)
			sub(/\\[[:space:]]*$/, "")
			for (i = 1; i <= NF; i++) {
				tok = $i
				sub(/^\+/, "", tok)
				if (tok != "") print tok
			}
			if (!cont) in_dep=0
		}
	' "$PKG_DIR/Makefile"
}

extract_conffiles() {
	awk '
		/^define Package\/homeproxy\/conffiles/ { in_cf=1; next }
		/^endef/ { in_cf=0 }
		in_cf && NF { print }
	' "$PKG_DIR/Makefile"
}

PKG_NAME="$(get_mk_value "PKG_NAME")"
if [ "$RELEASE_TYPE" == "release" ]; then
	PKG_VERSION="$(get_mk_value "PKG_VERSION")"
else
	PKG_VERSION="$PKG_SOURCE_DATE_EPOCH~$(git rev-parse --short HEAD)"
fi

DEPENDS_LIST="$(extract_depends_clean)"
CONFFILES_LIST="$(extract_conffiles)"
DEPENDS_APK="libc $(printf '%s\n' "$DEPENDS_LIST" | paste -sd ' ' -)"
DEPENDS_IPK="libc, $(printf '%s\n' "$DEPENDS_LIST" | paste -sd ',' - | sed 's/,/, /g')"

TEMP_DIR="$(mktemp -d -p "$BASE_DIR")"
trap 'rm -rf "$TEMP_DIR"' EXIT
TEMP_PKG_DIR="$TEMP_DIR/$PKG_NAME"
mkdir -p "$TEMP_PKG_DIR/lib/upgrade/keep.d/"
if [ "$PKG_MGR" == "apk" ]; then
	mkdir -p "$TEMP_PKG_DIR/lib/apk/packages/"
else
	mkdir -p "$TEMP_PKG_DIR/CONTROL/"
fi

cp -fpR "$PKG_DIR/root"/* "$TEMP_PKG_DIR/"

# Force mode 0755 on executables and 0644 on sourced/data files so checkout
# modes never leak into shipped packages.
chmod 0755 "$TEMP_PKG_DIR"/etc/homeproxy/scripts/*.sh \
	"$TEMP_PKG_DIR"/etc/init.d/* \
	"$TEMP_PKG_DIR"/usr/bin/homeproxy \
	"$TEMP_PKG_DIR"/etc/homeproxy/web/cgi-bin/api \
	"$TEMP_PKG_DIR"/usr/lib/homeproxy/firewall.sh \
	"$TEMP_PKG_DIR"/usr/lib/homeproxy/firewall_include.sh \
	"$TEMP_PKG_DIR"/etc/uci-defaults/homeproxy
chmod 0644 "$TEMP_PKG_DIR"/usr/lib/homeproxy/common.sh \
	"$TEMP_PKG_DIR"/usr/lib/homeproxy/*.lua

cat > "$TEMP_PKG_DIR/lib/upgrade/keep.d/$PKG_NAME" <<-EOF
/etc/homeproxy/certs/
/etc/homeproxy/resources/direct_list.txt
/etc/homeproxy/resources/proxy_list.txt
EOF

if [ "$PKG_MGR" == "apk" ]; then
	# Generate file list outside $TEMP_PKG_DIR before installing it so find
	# does not scan the file it is simultaneously writing.
	find "$TEMP_PKG_DIR" -type f,l -printf '/%P\n' | sort > "$TEMP_DIR/$PKG_NAME.list"
	mv "$TEMP_DIR/$PKG_NAME.list" "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.list"
	printf '%s\n' "$CONFFILES_LIST" > "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles"
	while IFS= read -r file; do
		[ -n "$file" ] && [ -f "$TEMP_PKG_DIR/$file" ] || continue
		sha256sum "$TEMP_PKG_DIR/$file" | sed "s,$TEMP_PKG_DIR/,," >> "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles_static"
	done < "$TEMP_PKG_DIR/lib/apk/packages/$PKG_NAME.conffiles"

	cat > "$TEMP_DIR/post-install" <<EOF
#!/bin/sh
[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s \${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$PKG_NAME"
add_group_and_user
default_postinst
exit 0
EOF

	cat > "$TEMP_DIR/post-upgrade" <<EOF
#!/bin/sh
export PKG_UPGRADE=1
[ "\${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s \${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$PKG_NAME"
add_group_and_user
default_postinst
exit 0
EOF

	cat > "$TEMP_DIR/pre-deinstall" <<EOF
#!/bin/sh
[ -s \${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. \${IPKG_INSTROOT}/lib/functions.sh
export root="\${IPKG_INSTROOT}"
export pkgname="$PKG_NAME"
default_prerm
EOF

	apk mkpkg \
		--info "name:$PKG_NAME" \
		--info "version:$PKG_VERSION" \
		--info "description:Modern meow-rs proxy for iptables-only (MiWiFi) routers" \
		--info "arch:noarch" \
		--info "origin:https://github.com/immortalwrt/homeproxy" \
		--info "url:" \
		--info "maintainer:Tianling Shen <cnsztl@immortalwrt.org>" \
		--info "provides:" \
		--script "post-install:$TEMP_DIR/post-install" \
		--script "post-upgrade:$TEMP_DIR/post-upgrade" \
		--script "pre-deinstall:$TEMP_DIR/pre-deinstall" \
		--info "depends:$DEPENDS_APK" \
		--files "$TEMP_PKG_DIR" \
		--output "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}.apk"

	mv "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}.apk" "$BASE_DIR/${PKG_NAME}_${PKG_VERSION}_all.apk"
else
	mkdir -p "$TEMP_PKG_DIR/CONTROL/"

	cat > "$TEMP_PKG_DIR/CONTROL/control" <<-EOF
		Package: $PKG_NAME
		Version: $PKG_VERSION
		Depends: $DEPENDS_IPK
		Source: https://github.com/immortalwrt/homeproxy
		SourceName: $PKG_NAME
		Section: net
		SourceDateEpoch: $PKG_SOURCE_DATE_EPOCH
		Maintainer: Tianling Shen <cnsztl@immortalwrt.org>
		Architecture: all
		Installed-Size: TO-BE-FILLED-BY-IPKG-BUILD
		Description:  Modern meow-rs proxy for iptables-only (MiWiFi) routers
	EOF
	chmod 0644 "$TEMP_PKG_DIR/CONTROL/control"

	printf '%s\n' "$CONFFILES_LIST" > "$TEMP_PKG_DIR/CONTROL/conffiles"

	cat > "$TEMP_PKG_DIR/CONTROL/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
default_postinst $0 $@
EOF
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/postinst"

	cat > "$TEMP_PKG_DIR/CONTROL/postinst-pkg" <<EOF
#!/bin/sh
[ -n "\${IPKG_INSTROOT}" ] || {
	(. /etc/uci-defaults/$PKG_NAME) && rm -f /etc/uci-defaults/$PKG_NAME
	exit 0
}
EOF
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/postinst-pkg"

	cat > "$TEMP_PKG_DIR/CONTROL/prerm" <<'EOF'
#!/bin/sh
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. "${IPKG_INSTROOT}/lib/functions.sh"
default_prerm $0 $@
EOF
	chmod 0755 "$TEMP_PKG_DIR/CONTROL/prerm"

	ipkg-build -m "" "$TEMP_PKG_DIR" "$TEMP_DIR"

	mv "$TEMP_DIR/${PKG_NAME}_${PKG_VERSION}_all.ipk" "$BASE_DIR/${PKG_NAME}_${PKG_VERSION}_all.ipk"
fi
