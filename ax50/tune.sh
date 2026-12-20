#!/bin/sh
# Apply the measured AX50 gateway tuning over SSH. Usage: ax50/tune.sh [root@192.168.0.1]
set -eu
host=${1:-root@192.168.0.1}
ssh "$host" sh -s <<'REMOTE'
set -eu
uci -q batch <<'UCI'
set firewall.@defaults[0].flow_offloading='1'
set firewall.@defaults[0].flow_offloading_hw='1'
set firewall.@zone[1].mtu_fix='1'
set network.wan.mtu='1492'
set network.globals.packet_steering='0'
set dhcp.@dnsmasq[0].cachesize='10000'
set dhcp.lan.leasetime='12h'
commit
UCI
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
ifup wan
REMOTE
