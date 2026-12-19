#!/bin/sh
# Called by /etc/init.d/packet_steering instead of the generic script, which
# would clear RPS on the conduit. CPU0 takes the RX interrupt; spread the rest.
for d in eth0 wan pppoe-wan br-lan lan1 lan2 lan3 lan4; do
	q=/sys/class/net/$d/queues/rx-0
	[ -d $q ] || continue
	echo e > $q/rps_cpus
	echo 2048 > $q/rps_flow_cnt
done
echo 4096 > /proc/sys/net/core/rps_sock_flow_entries
exit 0
