#!/usr/bin/env bash
# Profiling on a running 6.18 router; tools live in router RAM only (/tmp/prof).
#   prof.sh push                    copy perf, bpftool and libs (run from the OpenWrt tree that built the image)
#   prof.sh perf <tag> <seconds>    system-wide sampled profile; prints the top symbols
#   prof.sh bpf <prog.bpf.c> <seconds> <map>...   build, attach, wait, dump the maps as JSON lines
#   prof.sh scope <args>...         build and run ax50-scope (Rust loader for ax50/bpf); no args: usage
#   prof.sh install-exporter        keep "ax50-scope export" running from flash (repeat after every new kernel)
# env: ROUTER_SSH, VMLINUX (default: the one in build_dir; must be the running kernel)
set -eu
R=${ROUTER_SSH:-ssh -o BatchMode=yes root@192.168.0.1}
E='export LD_LIBRARY_PATH=/tmp/prof/usr/lib; mount -t debugfs none /sys/kernel/debug 2>/dev/null; mount -t tracefs none /sys/kernel/tracing 2>/dev/null; mount -t bpf bpf /sys/fs/bpf 2>/dev/null;'
V=${VMLINUX:-$(ls build_dir/target-*/linux-lantiq_xrx500/linux-6.18.*/vmlinux 2>/dev/null | head -1)}

# struct offsets are only valid for the exact kernel they came from
check_kernel() {
  syms=' T (ip_forward|udp_sendmsg|kfree_skb_list_reason|_etext)$'
  tc=$(ls -d staging_dir/toolchain-*/bin | head -1)
  want=$("$tc"/mips-openwrt-linux-nm "$V" | grep -E "$syms" | sort)
  have=$($R "grep -E '$syms' /proc/kallsyms" | sort)
  [ -n "$want" ] && [ "$want" = "$have" ] || { echo "$V is not the kernel running on the router; set VMLINUX" >&2; exit 1; }
  syms_built=$(awk '{ printf "%s%s:%s", (NR > 1 ? "," : ""), $1, $3 }' <<<"$want")
}

compile() { # <outdir> <src>...
  out=$1; shift
  [ -s "$out/offsets.h" ] || nix shell nixpkgs#pahole -c pahole -C sk_buff "$V" 2>/dev/null | awk '
    BEGIN { split("len skb_iif protocol network_header head data", f); for (i in f) want[f[i] ";"] = 1 }
    { for (i = 2; i < NF; i++) if ($i in want && $(i + 1) == "/*" && !seen[$i]++) {
        n = $i; sub(";", "", n); printf "#define SKB_%s %s\n", toupper(n), $(i + 2) } }' >"$out/offsets.h"
  [ "$(wc -l <"$out/offsets.h")" = 6 ] || { echo "could not read sk_buff from $V" >&2; exit 1; }
  inc="-I$out -Iax50/bpf -I$(nix eval --raw nixpkgs#libbpf.outPath)/include -I$(nix eval --raw nixpkgs#linuxHeaders.outPath)/include"
  for src; do
    nix shell nixpkgs#llvmPackages.clang-unwrapped -c \
      clang -target bpfeb -O2 -g -Wall -Wno-unused-function $inc -c "$src" -o "$out/$(basename "$src" .bpf.c).o"
  done
}

build_scope() { # sets bin
  check_kernel
  top=$PWD out=$PWD/ax50/scope/target/bpf target=mips-unknown-linux-musl
  mkdir -p "$out"; rm -f "$out/offsets.h"
  compile "$out" ax50/bpf/*.bpf.c
  (cd ax50/scope && AX50_BPF_DIR=$out AX50_KERNEL_SYMS=$syms_built STAGING_DIR=$top/staging_dir \
    CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_LINKER=$(ls "$top"/staging_dir/toolchain-*/bin/mips-openwrt-linux-gcc) \
    CARGO_TARGET_MIPS_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C target-feature=-crt-static' \
    cargo build -q --release --target $target -Z build-std=std,panic_abort)
  bin=ax50/scope/target/$target/release/ax50-scope
}

case ${1:-} in
push)
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  for n in perf bpftool-minimal libdw1 libtraceevent0 objdump libopcodes libbfd libbz2 libctf musl-fts tcpdump-mini libpcap1 strace; do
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
  src=$2 secs=$3 tmp=$(mktemp -d); shift 3
  trap 'rm -rf "$tmp"' EXIT
  check_kernel
  compile "$tmp" "$src"
  $R "cat > /tmp/prof/p.o; $E B=/tmp/prof/usr/libexec/bpftool-minimal; rm -rf /sys/fs/bpf/p
    \$B prog loadall /tmp/prof/p.o /sys/fs/bpf/p autoattach && sleep $secs && for m in $*; do \$B -j map dump name \$m; echo; done; rm -rf /sys/fs/bpf/p" <"$tmp/$(basename "$src" .bpf.c).o"
  ;;
scope)
  shift
  build_scope
  sum=$(md5sum <"$bin" | cut -d' ' -f1)
  $R "mkdir -p /tmp/prof; md5sum /tmp/prof/ax50-scope 2>/dev/null | grep -q $sum" ||
    $R 'cat > /tmp/prof/ax50-scope.new && chmod +x /tmp/prof/ax50-scope.new && mv /tmp/prof/ax50-scope.new /tmp/prof/ax50-scope' <"$bin"
  # a terminal, so that a lost connection stops the tool instead of leaving it behind
  ${R/#ssh /ssh -tt } "$E /tmp/prof/ax50-scope $*"
  ;;
install-exporter)
  build_scope
  guard=target/linux/lantiq/xrx500/base-files/etc/init.d/ax50-crashguard
  $R 'cat > /etc/init.d/ax50-crashguard && chmod +x /etc/init.d/ax50-crashguard && /etc/init.d/ax50-crashguard enable &&
    { [ -s /etc/ax50-unclean-boots ] || echo 1 > /etc/ax50-unclean-boots; }' <$guard
  $R 'cat > /usr/sbin/ax50-scope.new && chmod +x /usr/sbin/ax50-scope.new && mv /usr/sbin/ax50-scope.new /usr/sbin/ax50-scope' <"$bin"
  $R 'cat > /etc/init.d/ax50-scope && chmod +x /etc/init.d/ax50-scope && /etc/init.d/ax50-scope enable && /etc/init.d/ax50-scope restart' <ax50/scope/ax50-scope.init
  ;;
*) sed -n '2,8p' "$0"; exit 1 ;;
esac
