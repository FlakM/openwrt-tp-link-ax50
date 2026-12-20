#!/bin/sh
# Apply the measured AX50 gateway tuning over SSH. Usage: ax50/tune.sh [root@192.168.0.1]
set -eu
host=${1:-root@192.168.0.1}
dir=$(dirname "$0")
scp -q -O "$dir/dns-failover.sh" "$host:/usr/sbin/dns-failover"
scp -q -O "$dir/dns-failover.init" "$host:/etc/init.d/dns-failover"
ssh "$host" sh -s <<'REMOTE'
set -eu
chmod +x /usr/sbin/dns-failover /etc/init.d/dns-failover
grep -q dns-failover /etc/sysupgrade.conf ||
	printf '/usr/sbin/dns-failover\n/etc/init.d/dns-failover\n' >> /etc/sysupgrade.conf
/etc/init.d/dns-failover enable
/etc/init.d/dns-failover restart
uci -q delete dhcp.lan.dhcp_option || true
uci -q batch <<'UCI'
set firewall.@defaults[0].flow_offloading='1'
set firewall.@defaults[0].flow_offloading_hw='1'
set firewall.@zone[1].mtu_fix='1'
set network.wan.mtu='1492'
set network.globals.packet_steering='0'
set dhcp.@dnsmasq[0].cachesize='10000'
set dhcp.@dnsmasq[0].noresolv='1'
set dhcp.@dnsmasq[0].serversfile='/tmp/dns-upstream.conf'
set dhcp.lan.leasetime='12h'
add_list dhcp.lan.dhcp_option='6,192.168.0.1'
commit
UCI
/etc/init.d/firewall reload
/etc/init.d/dnsmasq restart
ifup wan
REMOTE
