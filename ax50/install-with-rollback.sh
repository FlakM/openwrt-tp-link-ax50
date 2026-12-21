#!/usr/bin/env bash
# Staged, self-reverting OpenWrt install from stock.
#   probe: unlock stock SSH, verify U-Boot saveenv with a harmless test boot of stock
#   flash: write OpenWrt to the inactive bank, boot it once, keep it only if Internet works
# Usage: install-with-rollback.sh <probe|flash> <fullimage> <web-password-file>
set -u
stage=$1 img=$2 pwfile=$3
ip=192.168.0.1
key=~/.ssh/ax50_ed25519
dir=$(cd "$(dirname "$0")" && pwd)
out=$(pwd)/out
bak=$out/backups
log() { echo "[$(date +%T)] $*"; }
ssh_r() { ssh -i "$key" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
  -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@$ip "$@"; }
online() { curl -fsS -m 8 -o /dev/null https://1.1.1.1/cdn-cgi/trace; }
stock_ui() { curl -fsS -m 5 "http://$ip/" | grep -q webpages/login.html; }
stock_down() { ! stock_ui; }
wait_for() {
  local secs=$1; shift
  local end=$((SECONDS + secs))
  while ((SECONDS < end)); do "$@" >/dev/null 2>&1 && return 0; sleep 10; done
  return 1
}
flasher() { python3 -I "$dir/flash-fullimage.py" --password "$(cat "$pwfile")" "$@" "$ip" "$img"; }
# Stock re-opens telnet from cron once a minute after a reboot; retry until it answers.
flasher_retry() {
  local end=$((SECONDS + 360)) rc
  while :; do
    flasher --skip-config-unlock "$@"; rc=$?
    { [ $rc != 1 ] || ((SECONDS > end)); } && return $rc
    sleep 15
  done
}
restore_stock_config() {
  local orig
  orig=$(find "$bak" -name 'tplink_config_orig_*.bin' -printf '%T@ %p\n' | sort -n | tail -n1 | cut -d' ' -f2-)
  [ -n "$orig" ] || { log "no original stock config backup"; return 1; }
  python3 -I "$dir/restore-stock-config.py" "$ip" "$orig" "$pwfile"
}
cleanup_stock_unlock() {
  restore_stock_config || { log "could not restore original stock config"; return 1; }
  wait_for 120 stock_down || log "stock UI did not go down after restore"
  wait_for 300 stock_ui || { log "stock UI did not return after restore"; return 1; }
  wait_for 180 online || log "internet not back yet after stock restore"
  log "original stock config restored (unlock removed)"
}

online || { log "no Internet, abort"; exit 1; }
mkdir -p "$bak"

case $stage in
probe)
  flasher --saveenv-test; rc=$?
  if [ $rc = 10 ]; then
    log "test armed, waiting for stock to reboot"
    wait_for 90 stock_down || log "stock UI did not go down yet"
    wait_for 360 stock_ui && wait_for 180 online || {
      log "stock did not come back online"; cleanup_stock_unlock; exit 4; }
    flasher_retry --saveenv-test; rc=$?
  fi
  if [ $rc = 0 ]; then
    log "saveenv verified; dry-running one-shot env"
    flasher_retry --oneshot --dry-run || rc=$?
  fi
  cleanup_stock_unlock
  [ $rc = 0 ] || { log "saveenv test failed rc=$rc; stock keeps running"; exit 2; }
  touch "$out/saveenv-verified"
  log "PROBE OK"
  ;;
flash)
  [ -f "$out/saveenv-verified" ] || { log "run probe first"; exit 1; }
  flasher --oneshot --no-reboot || {
    log "initial unlock/flash attempt failed; retrying via temporary telnet unlock"
    flasher_retry --oneshot --no-reboot || { log "flasher failed; stock keeps running"; exit 2; }
  }
  log "restoring original stock config (removes unlock) which reboots into OpenWrt once"
  restore_stock_config || { log "config restore failed; router still on stock, env armed"; cleanup_stock_unlock; exit 6; }
  wait_for 240 stock_down || { log "router did not reboot; still on stock, env armed"; exit 6; }

  log "waiting for OpenWrt SSH (one-shot boot)"
  if wait_for 420 ssh_r true; then
    ssh_r 'cat /etc/openwrt_release; ifstatus wan | head -n 20' || true
    log "waiting for Internet"
    if wait_for 360 online && ssh_r 'ping -c3 -W2 1.1.1.1' >/dev/null; then
      ssh_r 'cat > /tmp/a.bin && mtd write /tmp/a.bin ubootconfigA' <"$bak/permanent_ubootconfigA.bin" &&
        ssh_r 'cat > /tmp/b.bin && mtd write /tmp/b.bin ubootconfigB' <"$bak/permanent_ubootconfigB.bin" &&
        ssh_r 'touch /etc/ax50-confirmed && sync' && {
        log "OK: OpenWrt works and is now the permanent boot slot"
        exit 0
      }
      log "OpenWrt works but confirming failed; it will reboot to stock within 15 min"
      exit 5
    fi
    log "Internet check failed, rebooting to stock"
    ssh_r 'logread | tail -n 150' >"$out/openwrt-fail.log" 2>&1 || true
    ssh_r 'sync; (sleep 1; reboot) >/dev/null 2>&1 &' || true
  else
    log "OpenWrt SSH never came up; waiting for panic/watchdog reboot into stock"
  fi
  if wait_for 1500 stock_ui && wait_for 300 online; then
    log "ROLLED BACK: stock firmware active, Internet works"
    exit 3
  fi
  log "ROLLBACK NOT CONFIRMED: power-cycle the router; the saved env boots stock"
  exit 4
  ;;
esac
