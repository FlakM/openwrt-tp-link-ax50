#!/usr/bin/env bash
# Gateway benchmark with router-side counters, run from a wired LAN client.
# usage: ax50/bench.sh <label> [outdir]
# env: ROUTER_SSH="ssh root@192.168.0.1"  IPERF=iperf3  IPERF_HOST=<server>  SW=1 (also test software path)
set -u
label=${1:?label}
out=${2:-bench-$label}
mkdir -p "$out"
R=${ROUTER_SSH:-ssh -o BatchMode=yes root@192.168.0.1}
IPERF=${IPERF:-iperf3}
H=${IPERF_HOST:?set IPERF_HOST to an iperf3 server}
sum=$out/summary.txt
: >"$sum"
say() { echo "$*" | tee -a "$sum"; }

snap() {
  $R 'echo "#stat"; grep ^cpu /proc/stat; echo "#softirqs"; cat /proc/softirqs; echo "#interrupts"; cat /proc/interrupts
      echo "#datapath"; cat /sys/devices/platform/*datapath*/status 2>/dev/null
      echo "#conntrack"; cat /proc/sys/net/netfilter/nf_conntrack_count; cat /proc/net/stat/nf_conntrack
      echo "#softnet"; cat /proc/net/softnet_stat
      echo "#mem"; grep -E "MemFree|MemAvailable|Slab|SUnreclaim" /proc/meminfo
      echo "#link"; ip -s link show pppoe-wan; ip -s link show eth0; ip -s link show br-lan' >"$out/$1.snap" 2>&1
}

# per-CPU busy% and softirq% between two snapshots
cpu_delta() {
  awk -v tag="$3" '
    FNR==1 { f++ } /^#/ { sec=$1; next }
    sec=="#stat" { t=0; for (i=2;i<=9;i++) t+=$i; if (f==1) { T[$1]=t; I[$1]=$5; S[$1]=$8 } else {
      dt=t-T[$1]; if (dt>0) printf "%s %s busy=%d%% sirq=%d%%\n", tag, $1, (dt-($5-I[$1]))*100/dt, ($8-S[$1])*100/dt } }
  ' "$out/$1.snap" "$out/$2.snap" | tr '\n' ';' | sed 's/;$/\n/' >>"$sum"
  awk -v tag="$3" '
    FNR==1 { f++ } /^#/ { sec=$1; next }
    sec=="#datapath" { for (i=1;i<=NF;i++) if (split($i,kv,"=")==2 && kv[2] ~ /^[0-9]+$/) { k=$1"."kv[1]; if (f==1) A[k]=kv[2]; else if (kv[2]!=A[k] && kv[1] ~ /replace|pae|drop|err|fail|miss/) printf "%s dp %s +%d\n", tag, kv[1], kv[2]-A[k] } }
    sec=="#softnet" { if (f==1) d0+=strtonum("0x"$2); else d+=strtonum("0x"$2) }
    END { printf "%s softnet_dropped +%d\n", tag, d-d0 }
  ' "$out/$1.snap" "$out/$2.snap" >>"$sum"
}

run() { # name, command...
  local n=$1
  shift
  snap "$n.a"
  "$@" >"$out/$n.txt" 2>&1
  snap "$n.b"
}

ip3() { timeout $((${T:-20} + 15)) "$IPERF" -c "$H" -t "${T:-20}" -O 2 "$@"; }
rate() { grep -E "$2" "$out/$1.txt" | tail -1 | awk '{for(i=1;i<=NF;i++) if ($i ~ /bits\/sec/) print $(i-1), $i}'; }

phase() { # file tag, display suffix
  local s=$1 d=${2:-}
  run "down4$s" ip3 -R -P4
  say "down 4 streams$d: $(rate "down4$s" 'SUM.*receiver')"; cpu_delta "down4$s.a" "down4$s.b" "down4$s"
  run "down1$s" ip3 -R
  say "down 1 stream$d: $(rate "down1$s" 'receiver')"; cpu_delta "down1$s.a" "down1$s.b" "down1$s"
  run "up4$s" ip3 -P4
  say "up 4 streams$d: $(rate "up4$s" 'SUM.*receiver')"; cpu_delta "up4$s.a" "up4$s.b" "up4$s"
  run "udp$s" ip3 -R -u -b 300M
  say "udp 300M down$d: $(grep receiver "$out/udp$s.txt" | tail -1 | sed 's/.*sec *//')"
  run "bidir$s" ip3 --bidir -P2
  say "bidir$d: $(grep -E 'SUM.*receiver' "$out/bidir$s.txt" | awk '{printf "%s %s %s; ", $2, $(NF-3), $(NF-2)}')"; cpu_delta "bidir$s.a" "bidir$s.b" "bidir$s"
}

say "== $label $(date -Is)"
say "router: $($R 'uname -r; uptime' | tr '\n' ' ')"
say "idle ping: $(ping -4 -c30 -i0.2 -q 1.1.1.1 | tail -1)"
phase ""

ip3 -R -P4 >/dev/null 2>&1 &
say "ping under download: $(ping -4 -c60 -i0.25 -q 1.1.1.1 | tail -2 | tr '\n' ' ')"
wait

snap conn.a
t0=$(date +%s%N)
okc=0
for _ in $(seq 400); do curl -4 -s -m10 -o /dev/null -w '%{http_code}\n' https://www.cloudflare.com/cdn-cgi/trace & done >"$out/conn.txt"
wait
snap conn.b
say "400 parallel HTTPS: ok=$(grep -c 200 "$out/conn.txt") in $((($(date +%s%N) - t0) / 1000000)) ms"
cpu_delta conn.a conn.b conn

for d in example.com github.com wikipedia.org; do dig +tries=1 +time=2 @192.168.0.1 "$d" | awk '/Query time/{print $4}'; done >"$out/dns.txt"
say "dns via router (ms): $(tr '\n' ' ' <"$out/dns.txt")"

if [ "${SW:-0}" = 1 ]; then
  $R 'uci set firewall.@defaults[0].flow_offloading_hw=0; uci commit firewall; fw4 reload' >/dev/null 2>&1
  T=15 phase -sw " [sw offload]"
  $R 'uci set firewall.@defaults[0].flow_offloading=0; uci commit firewall; fw4 reload' >/dev/null 2>&1
  T=15 phase -none " [no offload]"
  $R 'uci set firewall.@defaults[0].flow_offloading=1; uci set firewall.@defaults[0].flow_offloading_hw=1; uci commit firewall; fw4 reload' >/dev/null 2>&1
  say "offload restored: $($R 'uci get firewall.@defaults[0].flow_offloading_hw')"
fi
"$(dirname "$0")/nettest.sh" 1 2>&1 | tee -a "$sum"
say "router after: $($R 'cat /proc/loadavg; grep -E "MemAvailable" /proc/meminfo' | tr '\n' ' ')"
