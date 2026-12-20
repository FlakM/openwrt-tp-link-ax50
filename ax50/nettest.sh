#!/usr/bin/env bash
# Gateway acceptance test, run from a wired LAN client: ax50/nettest.sh [rounds]
set -u
ok=0; bad=0
for _ in $(seq "${1:-3}"); do
  for u in https://1.1.1.1 https://github.com https://www.google.com https://cache.nixos.org \
    https://www.wikipedia.org https://api.github.com https://www.cloudflare.com https://fsn1-speed.hetzner.com; do
    c=$(curl -4 -s -m6 -o /dev/null -w '%{http_code}' "$u")
    if [ "$c" = 000 ]; then bad=$((bad + 1)); echo "FAIL $u"; else ok=$((ok + 1)); fi
  done
done
echo "tls ok=$ok bad=$bad"
printf 'path mtu 1492: '; ping -4 -c2 -W2 -M do -s 1464 9.9.9.9 >/dev/null 2>&1 && echo ok || echo FAIL
printf 'http/3: '; curl --http3-only -s -m8 -o /dev/null -w '%{http_code}\n' https://www.cloudflare.com
dl() {
  local tmp; tmp=$(mktemp)
  for _ in 1 2 3 4 5 6; do
    curl -4 -s -o /dev/null -m 12 -w '%{speed_download}\n' "$2" >>"$tmp" &
  done
  [ -n "${3:-}" ] && ping -4 -c40 -i0.25 -q 1.1.1.1 | tail -1 | sed 's/^/ping under load: /'
  wait
  awk -v n="$1" '{s+=$1} END{printf "download, 6 streams, %s: %.0f Mbps\n", n, s*8/1e6}' "$tmp"
  rm -f "$tmp"
}
dl hetzner https://fsn1-speed.hetzner.com/10GB.bin ping
dl ovh https://proof.ovh.net/files/10Gb.dat
