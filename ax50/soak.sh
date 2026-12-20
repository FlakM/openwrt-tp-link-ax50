#!/usr/bin/env bash
# Stability soak from a wired LAN client: ax50/soak.sh <minutes> <outdir>
# env: ROUTER_SSH, IPERF, IPERF_HOST (optional; adds a 10 s download every 5 minutes)
set -u
mins=${1:?minutes}; out=${2:?outdir}; mkdir -p "$out"
R=${ROUTER_SSH:-ssh -o BatchMode=yes -o ConnectTimeout=5 root@192.168.0.1}
log=$out/soak.csv
echo "time,ping_loss_pct,ping_avg_ms,https,uptime_s,slot,load1,mem_avail_kb,conntrack,pppoe,dp_err,softnet_drop,kern_warn,mbps" >"$log"
end=$(($(date +%s) + mins * 60)); n=0
while [ "$(date +%s)" -lt "$end" ]; do
  p=$(ping -4 -c20 -i0.2 -q 1.1.1.1 2>/dev/null | tr '\n' ' ')
  loss=$(echo "$p" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p'); avg=$(echo "$p" | sed -n 's|.*= [0-9.]*/\([0-9.]*\)/.*|\1|p')
  https=$(curl -4 -s -m6 -o /dev/null -w '%{http_code}' https://www.cloudflare.com/cdn-cgi/trace)
  st=$($R 'cut -d. -f1 /proc/uptime; grep -o "rootfs[A-C]" /proc/cmdline | head -1; cut -d" " -f1 /proc/loadavg
    awk "/MemAvailable/{print \$2}" /proc/meminfo; cat /proc/sys/net/netfilter/nf_conntrack_count
    ip -4 addr show pppoe-wan 2>/dev/null | grep -c inet
    tr " " "\n" </sys/devices/platform/*datapath*/status | awk -F= "/err=|fail=/{s+=\$2} END{print s+0}"
    awk "{s+=(\"0x\" \$2)+0} END{print s+0}" /proc/net/softnet_stat
    dmesg | grep -ciE "warn|bug|oops|call trace|timed out|rcu.*stall"' 2>/dev/null | tr '\n' ',')
  mbps=
  if [ -n "${IPERF_HOST:-}" ] && [ $((n % 10)) = 0 ]; then
    mbps=$(timeout 25 "${IPERF:-iperf3}" -c "$IPERF_HOST" -R -P4 -t 10 2>/dev/null | awk '/SUM.*receiver/{print $(NF-2)}')
  fi
  echo "$(date +%T),${loss:-100},${avg:-},$https,${st:-,,,,,,,,,}$mbps" >>"$log"
  n=$((n + 1)); read -r -t 24 <> <(:) || true
done
awk -F, 'NR>1 { n++; if ($2>0) l++; if ($4!=200) h++; if ($5!="") { if ($5+0<pu+0) rb++; pu=$5 } else miss++; if ($14!="") { s+=$14; c++; if (min==""||$14<min) min=$14 } if ($8!="") { ma=$8; if (m0=="") m0=$8 } }
  END { printf "samples=%d ping_loss_samples=%d https_fail=%d reboots=%d missed_samples=%d mem_avail_kb=%d->%d iperf_avg=%.0f iperf_min=%s\n", n, l, h, rb, miss, m0, ma, c?s/c:0, min }' "$log" | tee "$out/summary.txt"
