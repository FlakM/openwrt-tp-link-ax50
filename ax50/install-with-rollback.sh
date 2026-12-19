#!/usr/bin/env bash
# Flash OpenWrt from stock with a one-shot boot, verify Internet, make it permanent
# or roll back to stock and restore the original stock config.
# Usage: install-with-rollback.sh <fullimage> <web-password-file> [--dry-run]
set -u
img=$1 pwfile=$2 mode=${3:-}
ip=192.168.0.1
key=~/.ssh/ax50_ed25519
dir=$(cd "$(dirname "$0")" && pwd)
bak=$(pwd)/out/backups
log() { echo "[$(date +%T)] $*"; }
ssh_r() { ssh -i "$key" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@$ip "$@"; }
online() { curl -fsS -m 8 -o /dev/null https://1.1.1.1/cdn-cgi/trace; }
stock_ui() { curl -fsS -m 5 "http://$ip/" | grep -q webpages/login.html; }
wait_for() {
  local secs=$1
  shift
  local end=$((SECONDS + secs))
  while ((SECONDS < end)); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 10
  done
  return 1
}
latest() { find "$bak" -name "$1" -printf '%T@ %p\n' | sort -n | tail -n1 | cut -d' ' -f2-; }
restore_stock_config() {
  local orig
  orig=$(latest 'tplink_config_orig_*.bin')
  [ -n "$orig" ] || {
    log "no original stock config backup"
    return 1
  }
  wait_for 300 stock_ui || {
    log "stock web UI not reachable"
    return 1
  }
  python3 -I "$dir/restore-stock-config.py" "$ip" "$orig" "$pwfile" &&
    log "original stock config restored (unlock removed), router reboots"
}

online || {
  log "no Internet before flashing, abort"
  exit 1
}
log "preflight ok"

python3 -I "$dir/flash-fullimage.py" --oneshot ${mode:+$mode} --password "$(cat "$pwfile")" "$ip" "$img"
rc=$?
if [ "$mode" = --dry-run ]; then
  log "dry-run rc=$rc; restoring original stock config"
  restore_stock_config
  exit $rc
fi
[ $rc = 0 ] || {
  log "flasher failed rc=$rc"
  restore_stock_config
  exit 2
}

log "waiting for OpenWrt SSH (one-shot boot)"
if wait_for 300 ssh_r true; then
  ssh_r 'cat /etc/openwrt_release; ifstatus wan | head -n 20' || true
  log "waiting for Internet"
  if wait_for 360 online && ssh_r 'ping -c3 -W2 1.1.1.1' >/dev/null; then
    ssh_r 'cat > /tmp/a.bin && mtd write /tmp/a.bin ubootconfigA' <"$bak/permanent_ubootconfigA.bin" &&
      ssh_r 'cat > /tmp/b.bin && mtd write /tmp/b.bin ubootconfigB' <"$bak/permanent_ubootconfigB.bin" &&
      {
        log "OK: OpenWrt works and is now the permanent boot slot"
        exit 0
      }
    log "OpenWrt works but making it permanent failed; next reboot returns to stock"
    exit 5
  fi
  log "Internet check failed"
  ssh_r 'logread | tail -n 100' >"$(pwd)/out/openwrt-fail.log" 2>&1 || true
  ssh_r 'cat > /tmp/a.bin && mtd write /tmp/a.bin ubootconfigA' < "$(latest 'ubootconfigA_*.bin')" || true
  ssh_r 'cat > /tmp/b.bin && mtd write /tmp/b.bin ubootconfigB' < "$(latest 'ubootconfigB_*.bin')" || true
  ssh_r 'sync; (sleep 1; reboot) >/dev/null 2>&1 &' || true
else
  log "OpenWrt SSH never came up; waiting for panic reboot into stock"
fi

if wait_for 600 stock_ui && wait_for 300 online; then
  log "ROLLED BACK: stock firmware active, Internet works"
  restore_stock_config
  exit 3
fi
log "ROLLBACK NOT CONFIRMED: power-cycle the router; one-shot env boots stock"
exit 4
