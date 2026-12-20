#!/usr/bin/env bash
# Profiling on a running 6.18 router; tools live in router RAM only (/tmp/prof).
#   prof.sh push                    copy perf, bpftool and libs (run from the OpenWrt tree that built the image)
#   prof.sh perf <tag> <seconds>    system-wide sampled profile; prints the top symbols
#   prof.sh bpf <prog.bpf.c> <seconds> <map>...   build, attach, wait, dump the maps as JSON lines
# env: ROUTER_SSH
set -eu
R=${ROUTER_SSH:-ssh -o BatchMode=yes root@192.168.0.1}
E='export LD_LIBRARY_PATH=/tmp/prof/usr/lib; mount -t debugfs none /sys/kernel/debug 2>/dev/null; mount -t tracefs none /sys/kernel/tracing 2>/dev/null; mount -t bpf bpf /sys/fs/bpf 2>/dev/null;'
case ${1:-} in
push)
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  for n in perf bpftool-minimal libdw1 libtraceevent0 objdump libopcodes libbfd libbz2 libctf musl-fts; do
    f=$(ls bin/targets/lantiq/xrx500/packages/$n-[0-9]*.apk bin/packages/*/*/$n-[0-9]*.apk 2>/dev/null | head -1)
    staging_dir/host/bin/apk extract --allow-untrusted --destination "$tmp" "$f" >/dev/null
  done
  readelf=$(ls staging_dir/toolchain-*/bin/*-readelf | head -1)
  for f in "$tmp"/usr/lib/*.so*; do
    so=$($readelf -d "$f" 2>/dev/null | sed -n 's/.*SONAME.*\[\(.*\)\]/\1/p')
    [ -z "$so" ] || [ "$so" = "$(basename "$f")" ] || ln -sf "$(basename "$f")" "$tmp/usr/lib/$so"
  done
  tar -C "$tmp" -cz usr/bin usr/lib usr/libexec | $R 'mkdir -p /tmp/prof && tar -C /tmp/prof -xz'
  $R "$E /tmp/prof/usr/bin/perf --version"
  ;;
perf)
  tag=$2 secs=$3
  $R "$E cd /tmp/prof; P=usr/bin/perf
    \$P record -a -g -F 499 -e cpu-clock -o $tag.data sleep $secs >/dev/null 2>&1
    \$P report -i $tag.data --no-children --sort symbol --stdio 2>/dev/null | grep -E '^ +[0-9.]+%' | head -25"
  ;;
bpf)
  src=$2 secs=$3 obj=$(mktemp --suffix=.o); shift 3
  nix shell nixpkgs#llvmPackages.clang-unwrapped -c clang -target bpfeb -O2 -g \
    -I"$(nix eval --raw nixpkgs#libbpf.outPath)/include" -I"$(nix eval --raw nixpkgs#linuxHeaders.outPath)/include" -c "$src" -o "$obj"
  $R "cat > /tmp/prof/p.o; $E B=/tmp/prof/usr/libexec/bpftool-minimal; rm -rf /sys/fs/bpf/p
    \$B prog loadall /tmp/prof/p.o /sys/fs/bpf/p autoattach && sleep $secs && for m in $*; do \$B -j map dump name \$m; echo; done; rm -rf /sys/fs/bpf/p" <"$obj"
  rm -f "$obj"
  ;;
*) sed -n '2,6p' "$0"; exit 1 ;;
esac
