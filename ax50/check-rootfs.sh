#!/usr/bin/env bash
# Fail if a rootfs squashfs carries the proprietary Wave600 Wi-Fi firmware.
set -euo pipefail

rootfs=$(realpath "$1")
sums=$(realpath "${2:-target/linux/lantiq/xrx500/base-files/usr/share/ax50/wifi-firmware.sha256}")

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
${UNSQUASHFS:-unsquashfs} -n -d "$tmp/root" -excludes "$rootfs" dev >/dev/null
cd "$tmp/root"
find . -type f -exec sha256sum {} + >"$tmp/all"

bad=0
fail() {
  echo "FAIL: $*" >&2
  bad=1
}

[ "$(wc -l <"$sums")" -eq 9 ] || fail "expected 9 entries in $sums"
n=$(${UNSQUASHFS:-unsquashfs} -lls "$rootfs" dev 2>/dev/null | grep -c "^-" || true)
[ "$n" -eq 0 ] || fail "$n regular files under /dev are not checked"

while read -r hash name; do
  while read -r hit; do
    fail "firmware file name in rootfs: $hit"
  done < <(find . -name "$name")
  while read -r _ hit; do
    fail "firmware content in rootfs: $hit ($name)"
  done < <(grep "^$hash " "$tmp/all" || true)
done <"$sums"

for f in usr/sbin/ax50-wifi-firmware usr/share/ax50/wifi-firmware.sha256 \
  usr/sbin/unsquashfs lib/firmware/lantiq/phy11g_ip_BE.bin; do
  [ -e "$f" ] || fail "missing /$f"
done
find lib/modules -name wave600_wifi.ko | grep -q . || fail "missing wave600_wifi.ko"

[ "$bad" -eq 0 ] || exit 1
echo "OK: $(wc -l <"$tmp/all") files, no Wave600 firmware"
