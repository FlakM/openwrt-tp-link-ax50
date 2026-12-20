# eBPF on the AX50 (kernel 6.18)

Checked on the live router on 2026-12-20: OpenWrt main, kernel 6.18.68, MIPS interAptiv
(32-bit, big-endian), 4 CPUs, 187 MB usable RAM. Everything below was run there unless it
says "not tested".

## Quick start

```sh
cd ~/programming/flakm/openwrt-ax50-main-6.18        # the tree that built the running image
ax50/prof.sh push                                    # perf, bpftool and libs into router RAM (7.8 MB)
ax50/prof.sh bpf ax50/bpf/softirq_lat.bpf.c 10 hist
ax50/prof.sh bpf ax50/bpf/offload_path.bpf.c 20 cpu_path pae_ret pae_lat
```

`prof.sh bpf <source> <seconds> <map>...` compiles on the workstation, loads and attaches
on the router, waits, prints each map as one JSON line and unloads. `ROUTER_SSH` overrides
the ssh command. Nothing is written to flash; a reboot removes all of it.

## What the kernel supports

| Feature | State | Notes |
| --- | --- | --- |
| `bpf()` syscall | yes | root only (`unprivileged_bpf_disabled=2`) |
| JIT | yes | MIPS32 JIT, on by default; `bpftool prog show` reports `jited` sizes |
| Tracepoints | yes | 879 events: `irq`, `napi`, `net`, `skb`, `sched`, `tcp`, `qdisc`, `bridge`, `dsa`, `neigh`, `fib`, `raw_syscalls` |
| kprobes, kretprobes | yes | kernel functions and exported module symbols |
| perf events | yes | PMUs `cpu`, `software`, `tracepoint`, `kprobe`; use `cpu-clock`, the hardware counters are wrong on this SoC |
| tcx (`sched_cls`) | yes | `bpftool net attach tcx_ingress`, tested on `lo` |
| XDP | generic only | `bpftool net attach xdpgeneric`, tested on `lo`; no driver has native XDP |
| Maps | yes | hash, array, per-CPU, LRU, ringbuf, perf event array, stack trace; no `arena`, no `xskmap` |
| Program BTF | yes | objects built with `-g` load, and bpftool prints typed map values |
| Kernel BTF, CO-RE | no | no `/sys/kernel/btf/vmlinux` (`CONFIG_DEBUG_INFO_BTF` off) |
| fentry/fexit, `tp_btf`, LSM, kfuncs | no | all need kernel BTF |
| uprobes | no | `CONFIG_UPROBE_EVENTS` off |
| Syscall tracepoints | no | `CONFIG_FTRACE_SYSCALLS` off; `raw_syscalls/sys_enter` works |
| Function tracer | no | `available_tracers` is `nop` |
| `bpf_stats_enabled` | no data | the sysctl is accepted but bpftool shows no run counts |

`bpftool feature probe kernel` prints the full list of program types, map types and helpers.

To get CO-RE and fentry, set `CONFIG_KERNEL_DEBUG_INFO_BTF=y` in `ax50/diffconfig` and build a
new image. Not done: the kernel image is 3.7 MB and the slot A/B kernel volumes hold
3.0-3.1 MiB, so BTF only fits the slot C layout. Uprobes need `CONFIG_KERNEL_UPROBE_EVENTS=y`.

## Tools

On the router image: nothing. `prof.sh push` copies these from the build tree to `/tmp/prof`:

- `bpftool-minimal` 7.8.0 with libbpf 1.8 (`CONFIG_PACKAGE_bpftool-minimal=m`): loads,
  attaches, pins, dumps maps. It has no disassembler and no skeleton generation.
- `perf` 6.18 (`CONFIG_PACKAGE_perf=m`) with `objdump` and its libraries.

On the workstation: clang from nixpkgs (`clang -target bpfeb`), libbpf and kernel UAPI headers.
No cross toolchain is needed for the BPF object itself.

Not available:

- bpftrace and BCC: OpenWrt has no package, and both need LLVM on the device. Not attempted.
- A custom libbpf loader (for ring buffers or long-running collection) would have to be
  cross-built against `libbpf1` with the OpenWrt toolchain. Not tested; bpftool covers load,
  attach and map dumps, and `bpftool map event_pipe` reads perf event arrays.

## Build, load, read, unload by hand

```sh
# workstation
INC="-I$(nix eval --raw nixpkgs#libbpf.outPath)/include -I$(nix eval --raw nixpkgs#linuxHeaders.outPath)/include"
nix shell nixpkgs#llvmPackages.clang-unwrapped -c \
  clang -target bpfeb -O2 -g $INC -c ax50/bpf/offload_path.bpf.c -o /tmp/p.o
ssh root@192.168.0.1 'cat > /tmp/prof/p.o' < /tmp/p.o

# router
export LD_LIBRARY_PATH=/tmp/prof/usr/lib
B=/tmp/prof/usr/libexec/bpftool-minimal
mount -t tracefs none /sys/kernel/tracing     # needed for tracepoint IDs; not mounted by default
mount -t bpf bpf /sys/fs/bpf 2>/dev/null
$B prog loadall /tmp/prof/p.o /sys/fs/bpf/p autoattach
$B prog show; $B link show                    # what is loaded and where it is attached
$B map dump name cpu_path                     # add -j for JSON
rm -rf /sys/fs/bpf/p                          # detach and unload
```

`autoattach` attaches by section name (`tracepoint/<group>/<event>`, `kprobe/<function>`,
`kretprobe/<function>`) and pins the links next to the programs, so removing the pin
directory detaches everything. Programs disappear from `prog show` a moment later.

Network hooks are attached separately:

```sh
$B prog loadall /tmp/prof/t.o /sys/fs/bpf/t            # sections "tcx/ingress", "xdp"
$B net attach tcx_ingress pinned /sys/fs/bpf/t/count dev lo
$B net show dev lo
$B net detach tcx_ingress dev lo; rm -rf /sys/fs/bpf/t
```

## Writing programs for this kernel

Without kernel BTF there is no `vmlinux.h` and no CO-RE, and the kernel is 32-bit while
clang's BPF target is 64-bit. Kernel layouts are therefore written out by hand:

- Tracepoints: copy offsets from `/sys/kernel/tracing/events/<group>/<event>/format`.
  The first 8 bytes are the common header. Pointers and `long` are 4 bytes; declare them
  `__u32`. A `__data_loc` string is a `__u32` whose low 16 bits are the offset from the
  start of the record.
- kprobes: the context is the kernel's 32-bit `struct pt_regs`, which starts with 8 words of
  padding. Arguments are `regs[4]`-`regs[7]`, the return value is `regs[2]`; libbpf's
  `PT_REGS_PARM*` macros assume another layout. Use:

  ```c
  struct mips32_pt_regs { __u32 pad0[8]; __u32 regs[32]; };
  ```
- Kernel structures: read fields with `bpf_probe_read_kernel()` at offsets taken from the
  build tree, for example
  `nix shell nixpkgs#pahole -c pahole -C sk_buff build_dir/target-*/linux-lantiq_xrx500/linux-6.18.*/vmlinux`
  (`len` is at offset 84 in this build). Offsets change with every kernel build.
- Modules are stripped: only exported module functions can be probed. `grep grx500
  /proc/kallsyms` lists them (`grx500_pae_session_add`, `grx500_pae_session_del`,
  `grx500_pae_session_hit_stats`, `grx500_dcdp_xmit`, ...). Static driver functions such as
  the flow offload callback are not reachable.
- Multi-byte map keys and values are big-endian in raw bpftool output; `-j` adds a decoded
  `formatted` member when the object has BTF.

## The two examples

### `softirq_lat.bpf.c`: softirq run time

`hist[vector * 32 + log2(usec)]`, vectors as in `/proc/softirqs` (3 is NET_RX). Ten idle
seconds on the live router:

```
NET_RX   <    32 us 760      SCHED    <    16 us 2663
NET_RX   <   256 us 381      TIMER    <    32 us 248
NET_RX   <   512 us 110      RCU      <     4 us 420
NET_RX   <  1024 us 4
```

NET_RX runs above a few milliseconds while the hardware path carries the load mean the CPU
path is busy with something the switch did not take.

### `offload_path.bpf.c`: what reaches the CPU, and hardware NAT programming

- `cpu_path` (tracepoint `net/netif_receive_skb`): packets and bytes per device and CPU.
  This is the software path only; compare with `ethtool -S wan` for the total. A flow that
  should be offloaded but shows up here in volume was refused by the PAE.
- `pae_ret` (kretprobe `grx500_pae_session_add`): return codes, 0 means bound in hardware.
- `pae_lat`: log2(usec) histogram of the time one session add takes.

Twenty seconds with some new connections:

```
wan        cpu1 265 pkt 21331 B   cpu2 230 pkt 20477 B   cpu3 180 pkt 15794 B   cpu0 0
lan1       cpu1 406 pkt 42708 B   cpu2 265 pkt 38295 B   cpu3 221 pkt 28137 B   cpu0 0
pae_ret    0: 226
pae_lat    8-16 us: 65   16-32: 37   32-64: 28   64-128: 32   128-256: 12   256-512: 49   512-1024: 3
```

CPU 0 takes the interrupts and RPS hands the packets to CPUs 1-3. Every session add
succeeded and took under a millisecond. Refusals made before the hardware is touched
(unsupported encapsulation and the like) do not reach `grx500_pae_session_add`; those are
counted in `replace_err` and `last_stage` of `/sys/devices/platform/1e700000.datapath/status`.

## Cost and safety

- Memory: the tools take 7.8 MB of tmpfs. The two examples together used about 40 kB of
  locked memory (one page per program plus the maps); `MemAvailable` moved by 0.3 MB.
  Size maps explicitly; per-CPU maps cost four times their value size.
- The verifier rules out loops without a bound and bad memory access, so a program cannot
  hang the kernel by itself. The risk is where it is attached and how often it runs.
- The router panics on soft lockups and hung tasks, and the hardware watchdog resets it
  13-18 s after the last ping. With the one-shot boot armed a reset lands in slot B. Treat
  a stall as an outage.
- Hardware-offloaded packets never reach the CPU, so no probe sees them or slows them
  down. Probes on the software path run for every packet that is not offloaded: the first
  packets of each flow, traffic to the router itself, and everything when offload is off.
- Do not attach to: `sched/sched_switch`, timer and IRQ entry tracepoints, `kmem/*`, or
  kprobes on functions that run for every packet in the driver RX loop
  (`netif_receive_skb`, `__dev_queue_xmit`) while a software-path load test is running.
  The tracepoint versions used in the examples are fine at normal rates.
- kretprobes replace the return address and need a free instance per concurrent call;
  keep them off hot functions.
- Do not attach XDP or tcx programs to `eth0`, `wan` or `lan*` on the production router
  without a serial console: `eth0` carries the switch tag, and a program that drops or
  rewrites frames cuts off SSH. Test on `lo` or a spare port.
- If the ssh session dies while `prof.sh bpf` waits, the programs stay loaded. Clean up
  with `rm -rf /sys/fs/bpf/p`, then check `bpftool prog show` and
  `cat /sys/kernel/debug/kprobes/list`.

## Limits met

- `prof.sh bpf` failed with `failed to determine tracepoint ... perf event ID: -ENOENT`
  until tracefs was mounted; `prof.sh` now mounts it.
- No per-program run time: `kernel.bpf_stats_enabled=1` produced no `run_time_ns` in
  bpftool. Per-event overhead was not measured.
- No bpftrace, no CO-RE, no fentry, no uprobes (see the table for what would enable each).
- Packet and byte counts of hardware-offloaded flows are not observable with eBPF at all;
  the switch MAC counters (`ethtool -S <port>`) are the only source.
