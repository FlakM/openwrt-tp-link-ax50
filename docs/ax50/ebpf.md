# eBPF on the AX50 (kernel 6.18)

Checked on the live router on 2026-12-20: OpenWrt main, kernel 6.18.68, MIPS interAptiv
(32-bit, big-endian), 4 CPUs, 187 MB usable RAM. Everything below was run there unless it
says "not tested".

## Quick start

```sh
cd ~/programming/flakm/openwrt-ax50-main-6.18        # the tree that built the running image
ax50/prof.sh scope flows -s 10                       # readable output, see "ax50-scope"
ax50/prof.sh push                                    # perf, bpftool, tcpdump, strace into router RAM (10.7 MB)
ax50/prof.sh bpf ax50/bpf/softirq_lat.bpf.c 10 hist
ax50/prof.sh bpf ax50/bpf/offload_path.bpf.c 20 cpu_path pae_ret pae_lat
```

`prof.sh bpf <source> <seconds> <map>...` compiles on the workstation, loads and attaches
on the router, waits, prints each map as one JSON line and unloads. `ROUTER_SSH` overrides
the ssh command. Nothing is written to flash; a reboot removes all of it.

## ax50-scope

A Rust loader (`ax50/scope`, aya, 1.2 MB, no libbpf) with the programs from `ax50/bpf` built in.
`prof.sh scope <args>` builds it, copies it to `/tmp/prof` when it changed and runs it. Programs
detach when it exits.

| Command | Program | Shows |
| --- | --- | --- |
| `drops` | `drops.bpf.c` | dropped packets by reason, code location and interface, with the last flow |
| `flows` | `flows.bpf.c` | busiest IPv4 flows on the CPU path with their conntrack offload state |
| `dns` | `dns.bpf.c` | UDP DNS latency from clients and to upstream, slow and unanswered queries |
| `stalls` | `stalls.bpf.c` | softirq runs over 5 ms, run time per work item |
| `export` | `rtt.bpf.c`, `dns.bpf.c`, `drops.bpf.c`, `clients.bpf.c` | Prometheus metrics on `192.168.0.1:9101` |
| `watch` | `drops`, `dns`, `stalls`, `offload_path.bpf.c` | events as they happen; `--syslog` ships them to odroid |

- `rtt.bpf.c` times both halves of each TCP handshake at the router. It works with hardware offload
  because the first packets of a flow always cross the CPU, and across NAT because it matches
  sequence numbers instead of addresses. Handshakes with a retransmitted SYN give no internet sample.
- `export` answers a scrape in 9 ms and uses 2 MB of RAM. `prof.sh install-exporter` keeps it running
  as a service from the overlay (1.2 MB).
- The build needs a nightly cargo with `rust-src` (MIPS musl has no prebuilt std) and the OpenWrt
  toolchain as linker.
- `prof.sh` generates `offsets.h` from the build tree's `vmlinux` and refuses to run when its symbol
  addresses differ from the router's. Set `VMLINUX` for another image.
- Tests: `cd ax50/scope && AX50_KERNEL_SYMS= AX50_BPF_DIR=$PWD/target/bpf cargo test` after one `prof.sh scope` run.
- Cost, measured 2026-12-22: six-stream download 904 Mbit/s with `watch` running, 789 and 893
  without. The software path under load was not measured.

### Clients and destinations (`clients.bpf.c`)

`export` counts DNS queries per client for everybody. `--client-domains` adds domains and destinations for
the addresses in `--clients` only (default: amd-pc, work, odroid). Never add a family device. Packets of
other devices are not copied out of the kernel.

| Metric | Labels |
| --- | --- |
| `ax50_dns_client_queries_total` | `ip` |
| `ax50_dns_client_results_total` | `ip`, `result`: ok, nxdomain, error, unanswered (after 10 s) |
| `ax50_dns_client_domain_queries_total` | `ip`, `domain`, `result` |
| `ax50_client_connections_total` | `ip`, `domain`, `class`, `proto` |
| `ax50_client_internet_rtt_seconds_sum`, `_count` | same; TCP only |
| `ax50_client_tcp_sent_bytes_total`, `ax50_client_tcp_received_bytes_total` | same; TCP only |
| `ax50_client_offloaded_sent_packets_total`, `ax50_client_offloaded_received_packets_total` | same |

- `class` comes from the DSCP of the SYN: 10 `claude`, 12 `opencode`, 14 `agent_child`, else `none`. See
  `agent-dscp.md`.
- `domain` is the registrable part. It comes from the TLS server name when the ClientHello still crosses the
  CPU, else from DNS answers. Only the last name per address is kept, so two sites behind one CDN address
  can be mixed up. The first 200 domains get a label, the rest is `other`.
- amd-pc asks AdGuard on odroid directly, so most of its DNS never reaches the router. Its names come from TLS.
- DNS names are taken only from queries to a private address: AdGuard's fallback sends the whole household's
  lookups to public resolvers from odroid's address.
- `unnamed` has no known name; `cloudflare-warp-tunnel` is work's WARP, where the router sees only the tunnel.
- Bytes come from TCP sequence numbers. The FIN, and packets after 30 s of silence, cross the CPU even when
  the flow was offloaded. So bytes appear in one step at that moment: use `increase()` over an hour, not a
  short `rate()`. More than 3 GB between two such packets is lost or counted modulo 4 GB.
- Offloaded packets come from the NAT driver's tracepoints (`grx500_pae/*`, images from 2026-12-24) and stay 0 on older images. They are read when the kernel polls the engine, about every 3 s; the last seconds of a flow
  are missing. UDP has packets but no bytes. A flow offloaded before the exporter started is not counted.
- The maps take 0.56 MB of locked memory.

### Per-flow counters of the packet engine

- The engine has one 32-bit counter per session. It counts packets here; the vendor driver switches it to
  bytes with bit 11 (`RSCNTMD`) of `PCE_GCTRL_1` (0x457). Our driver leaves the bit at 0 (`gctrl1=0201`
  in the datapath status) and reports 0 bytes, so conntrack has no bytes for offloaded flows.
- Conntrack packet counts of offloaded flows are wrong. `grx500_pae_session_hit_stats()` tries to clear the
  counter with `GRX500_PAE_OP_SESS_HIT`, which clears only the hit bit, so every poll adds the whole
  count again (19.6 billion packets for one tunnel). The vendor clears it with a full session write.
- To get bytes for every protocol: set the bit in `grx500_pae_init()`, remember the last value per session,
  and pass the difference to `flow_stats_update()` as bytes. Needs a new driver module; not tested.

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
- `tcpdump-mini` and `strace` (`=m` as well). `tcpdump` does not see hardware-offloaded packets.
- `perf` 6.18 (`CONFIG_PACKAGE_perf=m`) with `objdump` and its libraries.

On the workstation: clang from nixpkgs (`clang -target bpfeb`), libbpf and kernel UAPI headers.
No cross toolchain is needed for the BPF object itself.

Not available:

- bpftrace and BCC: OpenWrt has no package, and both need LLVM on the device. Not attempted.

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
- `bpf_probe_read_kernel()` of 8 bytes or more returns `-EFAULT` when source and destination are both
  8-byte aligned. On 32-bit EVA kernels `kernel_ld` in `asm-eva.h` expands to `user_lw`, so
  `copy_from_kernel_nofault()` loads with `lwe`, which addresses user space. Read 4 bytes at a time
  (`rd32`, `rd_words` in `ax50.bpf.h`). A kernel fix would need a new image.
- Bitfields in UAPI structs (`iphdr.version`) follow the workstation's byte order; mask by hand.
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

## The first two programs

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
- `pae_ret` (tracepoint `grx500_pae/grx500_pae_session_add`): return codes, 0 means bound in hardware.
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
- A tool that crashes the kernel after `ax50-bootconfirm`'s two minutes would loop for ever.
  `ax50-crashguard` counts boots since the last clean shutdown in `/etc/ax50-unclean-boots`; on the
  third the exporter does not start and syslog says so. A clean reboot resets the count.
- Never leave a kprobe attached. The probes on `grx500_pae_session_add` and
  `grx500_pae_session_hit_stats` crashed the kernel four times in 14 hours (2026-12-22/23,
  `Break instruction in kernel code` in the `nf_ft_offload_add` worker, `epc` in the probe's
  instruction slot), each a reboot. `ax50-scope` uses tracepoints only; the NAT driver has its own
  (`include/trace/events/grx500_pae.h`).
- Do not attach XDP or tcx programs to `eth0`, `wan` or `lan*` on the production router
  without a serial console: `eth0` carries the switch tag, and a program that drops or
  rewrites frames cuts off SSH. Test on `lo` or a spare port.
- If the ssh session dies while `prof.sh bpf` waits, the programs stay loaded. Clean up
  with `rm -rf /sys/fs/bpf/p`, then check `bpftool prog show` and
  `cat /sys/kernel/debug/kprobes/list`.

## Limits met

- logd eats the first 16 characters of a message that looks like it starts with a timestamp; write to
  the log with `syslog()`, not raw datagrams on `/dev/log`.
- `prof.sh bpf` failed with `failed to determine tracepoint ... perf event ID: -ENOENT`
  until tracefs was mounted; `prof.sh` now mounts it.
- No per-program run time: `kernel.bpf_stats_enabled=1` produced no `run_time_ns` in
  bpftool. Per-event overhead was not measured.
- No bpftrace, no CO-RE, no fentry, no uprobes (see the table for what would enable each).
- Offloaded packets themselves are not visible to eBPF. Per-flow packet counts and TCP bytes can still be
  derived, see "Clients and destinations".
