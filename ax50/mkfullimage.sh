#!/usr/bin/env bash
# Pack sysupgrade kernel+rootfs into the multi-uImage fullimage used by flash-fullimage.py
set -eu
out=bin/targets/lantiq/xrx500
sup=$(ls "$out"/*tplink_archer-ax50-v1*-sysupgrade.bin)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -xf "$sup" -C "$tmp"
dir=$(echo "$tmp"/sysupgrade-*)
mkimage=staging_dir/host/bin/mkimage
$mkimage -A mips -O linux -T filesystem -C lzma -a 0 -e 0 -n 'LTQCPE RootFS' \
  -d "$dir/root" "$tmp/rootfs.uimg" >/dev/null
cat "$tmp/rootfs.uimg" > "$tmp/payload"
pad=$(( (16 - $(wc -c < "$tmp/rootfs.uimg") % 16) % 16 ))
head -c "$pad" /dev/zero >> "$tmp/payload"
cat "$dir/kernel" >> "$tmp/payload"
$mkimage -A mips -O linux -T multi -C none -a 0 -e 0 -n 'OpenWrt Fullimage' \
  -d "$tmp/payload" "$out/openwrt-ax50-fullimage.img" >/dev/null
cp "$dir/kernel" "$out/kernelB.uImage"
cp "$dir/root" "$out/rootfsB.squashfs"
sha256sum "$out"/openwrt-ax50-fullimage.img "$out"/kernelB.uImage "$out"/rootfsB.squashfs
