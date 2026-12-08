#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# fw3 include entry point: re-applies homeproxy iptables rules on firewall
# reload/restart so they survive fw3 flushing the base chains. Registered as a
# `config include` in /etc/config/firewall (type=script, reload=1). Only acts
# while the service is active (flag set by the init script) so a stopped
# service is not resurrected by a firewall reload.
# "reload" (not "start") keeps the ipsets alive: dnsmasq answers from its
# cache do not re-add the learned wan_proxy/wan_direct/gfw members, so
# destroying those sets would silently drop dynamic domain steering until
# every name re-resolves.
[ -f /var/run/homeproxy/firewall.active ] || exit 0
HP_LIB_DIR=/usr/lib/homeproxy
for _e in /etc/homeproxy/env.sh /data/other_vol/homeproxy/env.sh; do
	[ -f "$_e" ] && { . "$_e"; break; }
done
for _fw in "$HP_LIB_DIR/firewall.sh" \
	/data/other_vol/homeproxy/lib/firewall.sh \
	/usr/lib/homeproxy/firewall.sh; do
	[ -f "$_fw" ] && exec sh "$_fw" reload
done
exit 0