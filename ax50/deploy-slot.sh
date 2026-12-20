#!/usr/bin/env bash
# Unattended install of an image into slot C with automatic fallback to slot B.
#   deploy-slot.sh install <kernel.uImage> <rootfs.squashfs> [--keep-overlay]
#   deploy-slot.sh trial      boot slot C once; any reset returns to slot B
#   deploy-slot.sh promote    make slot C the default; it re-arms itself after every healthy boot
#   deploy-slot.sh fallback   make slot B the default again
#   deploy-slot.sh status
# env: ROUTER_SSH (default: ssh -o BatchMode=yes root@192.168.0.1), ROUTER_IP
set -eu
here=$(cd "$(dirname "$0")" && pwd)
IP=${ROUTER_IP:-192.168.0.1}
export ROUTER_SSH=${ROUTER_SSH:-ssh -o BatchMode=yes -o ConnectTimeout=5 root@$IP}
r() { $ROUTER_SSH "$@"; }
env_() { python3 -I "$here/ubootenv.py" "$@"; }
slot() { r 'grep -o "rootfs[A-C]" /proc/cmdline | head -1' 2>/dev/null || true; }
leb=126976

wait_boot() { # prints the slot that came up
  local t0 s
  t0=$(date +%s)
  while ping -c1 -W1 "$IP" >/dev/null 2>&1 && [ $(($(date +%s) - t0)) -lt 60 ]; do :; done
  while [ $(($(date +%s) - t0)) -lt 600 ]; do
    s=$(slot)
    [ -n "$s" ] && {
      echo "$s"
      return 0
    }
    read -r -t 3 <> <(:) || true
  done
  return 1
}

case ${1:-} in
  install)
    kern=$2 root=$3 keep=${4:-}
    [ "$(slot)" = rootfsB ] || {
      echo "install only from slot B (run: $0 fallback)"
      exit 1
    }
    [ "$(env_ show bootcmd)" = "bootcmd=run boot_slotb" ] || {
      echo "bootcmd is not the slot B default"
      exit 1
    }
    ks=$(wc -c <"$kern") rs=$(wc -c <"$root")
    kl=$((ks / leb + 3)) rl=$((rs * 115 / 100 / leb + 1))
    r "ubirmvol /dev/ubi0 -N kerneltest 2>/dev/null; ubirmvol /dev/ubi0 -N kernelC 2>/dev/null; ubirmvol /dev/ubi0 -N rootfsC 2>/dev/null; true"
    [ "$keep" = --keep-overlay ] || r "ubirmvol /dev/ubi0 -N rootfs_dataC 2>/dev/null; true"
    r "set -e; ubimkvol /dev/ubi0 -N kernelC -S $kl >/dev/null; ubimkvol /dev/ubi0 -N rootfsC -S $rl >/dev/null
     ubinfo /dev/ubi0 -N rootfs_dataC >/dev/null 2>&1 || {
       free=\$(ubinfo /dev/ubi0 | awk '/available logical/{print \$6}'); [ \$free -ge 28 ] || { echo 'no room for overlay'; exit 1; }
       ubimkvol /dev/ubi0 -N rootfs_dataC -S \$((free - 4)) >/dev/null; }"
    for v in kernelC:$kern:$ks rootfsC:$root:$rs; do
      IFS=: read -r name file size <<<"$v"
      id=$(r "ubinfo /dev/ubi0 -N $name | awk '/Volume ID/{print \$3}'")
      r "cat > /tmp/img.bin && ubiupdatevol /dev/ubi0_$id /tmp/img.bin && rm /tmp/img.bin" <"$file"
      got=$(r "head -c $size /dev/ubi0_$id | md5sum | cut -d' ' -f1")
      [ "$got" = "$(md5sum <"$file" | cut -d' ' -f1)" ] || {
        echo "$name verify failed"
        exit 1
      }
      echo "$name written and verified (volume $id)"
    done
    rid=$(r "ubinfo /dev/ubi0 -N rootfsC | awk '/Volume ID/{print \$3}'")
    args=$(env_ show slotb_args | sed -e 's/^slotb_args=//' -e 's/rootfsB/rootfsC/' -e "s/ubiblock0_[0-9]*/ubiblock0_$rid/" -e 's/ *$//')
    env_ set "slotc_args=$args overlay_vol=rootfs_dataC" \
      'boot_slotc=run ubi_init; ubi read 0x84000000 kernelC; run slotc_args; bootm 0x84000000; reset' \
      'oneshot=setenv bootcmd run boot_slotb; saveenv' boot_test= test_args= wd_arm= boot_v= slotb_argsm=
    ;;
  trial)
    [ "$(slot)" = rootfsB ] || {
      echo "trial starts from slot B"
      exit 1
    }
    env_ set "slotc_args=$(env_ show slotc_args | sed -e 's/^slotc_args=//' -e 's/ ax50_rearm=1//')" 'bootcmd=run oneshot; run boot_slotc'
    r 'sync; reboot' || true
    s=$(wait_boot) || {
      echo "router did not come back; power-cycle returns slot B"
      exit 2
    }
    echo "booted: $s ($(r uname -r))"
    [ "$s" = rootfsC ] || exit 3
    ;;
  promote)
  cur=$(slot)
  env_ show boot_slotc | grep -q kernelC || { echo "slot C is not installed"; exit 1; }
  env_ set "slotc_args=$(env_ show slotc_args | sed -e 's/^slotc_args=//' -e 's/ ax50_rearm=1//') ax50_rearm=1" 'bootcmd=run oneshot; run boot_slotc'
  if [ "$cur" != rootfsC ]; then
    r 'sync; reboot' || true
    s=$(wait_boot) || { echo "router did not come back; power-cycle returns slot B"; exit 2; }
    echo "booted: $s ($(r uname -r))"
    [ "$s" = rootfsC ] || exit 3
  fi
  echo "slot C re-arms itself about 2 minutes after each healthy boot (logread -e ax50-bootconfirm)"
  ;;
fallback)
    env_ set 'bootcmd=run boot_slotb'
    [ "$(slot)" = rootfsB ] || {
      r 'sync; reboot' || true
      echo "booted: $(wait_boot)"
    }
    ;;
  status)
    echo "running: $(slot) $(r uname -r)"
    env_ show bootcmd oneshot boot_slotc slotc_args
    r 'ubinfo -a | grep -E "Name|^Size|available logical" | paste - - 2>/dev/null | head -12'
    ;;
  *)
    sed -n '2,8p' "$0"
    exit 1
    ;;
esac
