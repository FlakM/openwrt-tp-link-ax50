#!/bin/sh
# Point dnsmasq at the filtering resolver; use public DNS while it is down.
PRIMARY=192.168.0.102
FALLBACK="1.1.1.1 9.9.9.9"
FILE=/tmp/dns-upstream.conf
state=$(cat /tmp/dns-upstream.state 2>/dev/null)
fails=0

use() {
	[ "$state" = "$1" ] && return
	state=$1
	shift
	for s in "$@"; do echo "server=$s"; done > $FILE
	echo "$state" > /tmp/dns-upstream.state
	killall -HUP dnsmasq 2>/dev/null
	logger -t dns-failover "upstream: $state ($*)"
}

[ "$1" = init ] && { state=; use primary $PRIMARY; exit 0; }

while :; do
	if nslookup -timeout=1 -retry=1 -type=a example.com $PRIMARY >/dev/null 2>&1; then
		fails=0
		use primary $PRIMARY
	else
		fails=$((fails + 1))
		[ $fails -ge 2 ] && use fallback $FALLBACK
	fi
	sleep 2
done
