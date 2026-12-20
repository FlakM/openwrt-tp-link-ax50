# AX50: unattended kernel upgrades without UART

Everything here runs from a wired LAN client over SSH. No button, cable or power-cycle is needed
as long as the fallback slot stays intact.

## Flash layout

One UBI device (`system_sw`), three systems:

| Slot | Volumes | Content | Role |
|---|---|---|---|
| A | `kernelA` `rootfsA` `data_vol` | TP-Link stock | never touched |
| B | `kernelB` `rootfsB` `rootfs_data` | OpenWrt 25.12, kernel 6.12 | fallback |
| C | `kernelC` `rootfsC` `rootfs_dataC` | OpenWrt main, kernel 6.18 | default |

- Slot C has its own overlay: the image honours `overlay_vol=<name>` on the kernel command line.
- Slot C is loaded at `0x84000000`. The 6.18 kernel is 13 MB uncompressed and would overwrite
  itself while decompressing from the stock load address `0x80800000`.
- Never run `sysupgrade` in slot C: `nand.sh` hard-codes `rootfs_data` and would destroy slot B's overlay.

## Why a bad kernel cannot strand the router

1. **One-shot boot.** `bootcmd=run oneshot; run boot_slotc` with
   `oneshot=setenv bootcmd run boot_slotb; saveenv`. U-Boot makes slot B the default *before* it
   starts slot C, so any reset lands in slot B.
2. **Hardware watchdog.** The GIC watchdog is armed in the first instructions of the kernel
   (`CONFIG_GRX500_WDT_EARLY`), then fed by the `grx500_wdt` driver and procd. A hang at any
   stage resets the SoC 13-18 s after the last ping.
3. **Boot confirmation.** With `ax50_rearm=1` on the command line, `ax50-bootconfirm` waits for
   120 s of local health (ubus, `br-lan`, dropbear; the ISP is not part of it) and then re-arms
   the one-shot with `fw_setenv`. A boot that never gets healthy reboots after 10 minutes.

Measured: with watchdog feeding stopped on purpose, the router was back on slot B 83 s later.

## Upgrade procedure

```sh
export ROUTER_SSH="ssh -o BatchMode=yes root@192.168.0.1"
ax50/deploy-slot.sh fallback                     # only if slot C is running: boot slot B
ax50/deploy-slot.sh install kernelB.uImage rootfsB.squashfs
ax50/deploy-slot.sh trial                        # one boot of slot C, next reset returns to B
ax50/nettest.sh 1 && ax50/bench.sh trial         # acceptance
ax50/deploy-slot.sh promote                      # slot C becomes the self-re-arming default
ax50/soak.sh 60 soak-out
```

- `install` wipes slot C including its overlay (`--keep-overlay` keeps it), writes both volumes
  and verifies them by MD5. It does not change `bootcmd`.
- Image files come from `ax50/mkfullimage.sh` in the OpenWrt tree
  (`bin/targets/lantiq/xrx500/kernelB.uImage`, `rootfsB.squashfs`).
- Configuration for slot C is baked in through the untracked `files/` directory of the build tree.
- `ax50/ubootenv.py show|set` edits the redundant U-Boot environment and refuses any `bootcmd`
  that is not one of the known-safe forms.
- If the router does not answer 10 minutes after a reboot, a power-cycle boots slot B.

## Diagnosing a kernel that does not boot

The 6.18 port hung twice before userspace. Both were found without a console:

- `ax50/debug/ramlog-watchdog-6.18.diff` (apply in the kernel build dir, never commit) mirrors
  the console into RAM at physical `0x2e800000`, above the memory Linux uses, and pets the
  watchdog from CPU0 only for the first 420 s.
- After the watchdog reset, slot B reads the log back with the module built from
  `ax50/debug/ramlog-reader.c` (`insmod ... count=0 dump_phys=0x2e800000 dump_len=0x40000; cat /proc/ramlog`).
- Do not write to physical `0x2f000000`; it resets the SoC.
- GIC VP-local registers address the executing CPU: pet the watchdog on CPU0 only, and write
  `0x23` to `WD_CONFIG0` (without bit 5 it does not count while the CPU idles).

Findings from that work:

- 6.18 `irq-mips-gic.c` no longer programs VP-local interrupts on single-cluster systems, so the
  CP0 timer never fired and `calibrate_delay()` hung. Fixed by patch 066.
- The wave600 calibration extraction only ran on flash boots; it now also runs from an initramfs.

## Profiling

The 6.18 kernel has perf events, kprobes, tracepoints and the eBPF JIT. Tools are copied into
router RAM when needed and are not part of the image.

```sh
ax50/prof.sh push                                  # from the OpenWrt tree that built the image
ax50/prof.sh perf sw-down 15                       # while a load test runs
ax50/prof.sh bpf ax50/bpf/softirq_lat.bpf.c 15 hist
```

- Use `cpu-clock` sampling. The hardware cycle counters report impossible values on this SoC.
- `0xa0946790` in reports is the idle loop seen through the EVA alias; count it as idle.
- BTF is off (no room in the kernel volume budget), so eBPF programs must use tracepoint
  layouts or raw kprobe arguments, compiled with `clang -target bpfeb`.
- `docs/ax50/ebpf.md` lists what the kernel supports, how to write programs for it and the
  second example, `ax50/bpf/offload_path.bpf.c`.
- `ax50/bench.sh <label>` records throughput together with per-CPU load, softnet drops and
  datapath counters; `SW=1` adds runs with hardware and all flow offload disabled.

## Switch VLANs

The LAN bridge is VLAN-unaware. `grx500-gswip` puts unaware ports into transparent VLAN
mode (`PCE_PCTRL` bit 5) so 802.1Q tags pass through untouched and `br-lan.<vid>`
interfaces work; without it the chip strips tags in both directions. Bridge VLAN
filtering (`bridge-vlan` sections) loses untagged traffic and is not usable yet.

The switch modules are loaded by preinit from the read-only image, before the overlay
is mounted. A changed `grx500-*.ko` only takes effect through a new image.

## VLAN hardware offload

Flows of a `br-lan.<vid>` interface are routed by the PAE like untagged ones. The stock
firmware does the same (`add_vlan_entry` in `ltq_pae_hal.ko`, `GSW_PCE_EG_VLAN_*` in the
kernel), and `grx500-pae.c` follows it:

- GSWIP-R runs VLAN-aware (`PCE_GCTRL_0` bit 14). Without it a tag is never removed.
- PCE table `0x1e` (egress VLAN treatment, 256 entries) says what happens to the tag when a
  frame leaves a port. Value word 0 bit 0 enables the entry, word 1 holds remove (bit 2),
  insert (bit 3) and the VID (bits 15:4). An entry without bit 0 strips the tag, so all
  entries default to "keep"; otherwise tagged frames reach the CPU untagged and ARP on the
  VLAN stops.
- `PCE_EVLANCFG` (`0x541 + 0x10 * port`) with bit 15 set selects the entry by bits 11:8 of
  the session's destination sub-interface, added to the start index in bits 7:0. Each port
  owns 16 entries; entry 0 is "keep", the rest are allocated per (remove, insert, VID).
- A session towards the VLAN carries the sub-interface of an "insert VID" entry on the LAN
  port. A session coming from the VLAN carries a "remove" entry on its egress port.
- GSWIP-L stays in transparent mode and never touches the tag.

Limits:

- One 802.1Q tag. QinQ, PPPoE inside a VLAN on the WAN side and flows through a
  filtering bridge stay on the software path.
- VLAN to VLAN routing would need remove and insert in one entry. That is refused
  because it could not be tested with a single VLAN.
- Flows from a VLAN to the radios are refused: the radios use the sub-interface for the
  station.
- 15 different tag treatments per port.

Check with `cat /sys/devices/platform/*datapath*/status`: `replace_err` stays put while
VLAN flows start, `last_stage=11` marks a refused VLAN flow.

Measured 2026-12-20, six parallel HTTP downloads, router CPU 93-99 % idle in all
hardware rows:

| Path | Before | After |
|---|---|---|
| IoT VLAN client (odroid, VLAN 20) | 294-308 Mbit/s, 37 % softirq | 729-732 Mbit/s |
| Same client, untagged LAN | - | 703-808 Mbit/s |
| amd-pc, untagged LAN | 911 Mbit/s | 904-919 Mbit/s |
| LAN to IoT, one TCP stream | 369 Mbit/s, 42 % softirq | 936 Mbit/s |

The odroid tops out below the line rate on either network: 16 alternating runs gave
662 Mbit/s on the VLAN and 672 Mbit/s untagged on average.

Not covered: Wi-Fi clients, IPv6, more than one VLAN, kernel 6.12 (compiled only).

## Results, 2026-12-20

Same line, same client, iperf3 to a remote server (4 streams unless noted).

| Test | 6.12 | 6.18 |
|---|---|---|
| Download, hardware offload | 855 Mbit/s | 875 Mbit/s |
| Download, 1 stream | 564 Mbit/s | 512 Mbit/s |
| Upload | 161 Mbit/s | 187 Mbit/s |
| Router CPU during hardware-offloaded download | 0-1 % | 0-1 % |
| Download, software flow offload | 239 Mbit/s | 284 Mbit/s |
| Download, no offload | 236 Mbit/s | 308 Mbit/s |
| UDP 300 Mbit/s loss, software flow offload | 31 % | 0.33 % |
| UDP 300 Mbit/s loss, no offload | 50 % | 0.09 % |
| 400 parallel HTTPS requests | 400 ok, 2.0 s | 400 ok, 1.8 s |
| Ping idle / under download | 8.2 / 9.6 ms | 8.2 / 12.2 ms |

Upload is limited by the line and varies between runs (160-220 Mbit/s).

Software path profile on 6.18 (277 Mbit/s download): about 54 % idle across the four CPUs,
`memcpy` 15 %, `csum_partial` 2 %. The per-packet copy in the datapath RX path is the first
thing to remove if the software path ever matters. NET_RX softirq runs are mostly 32 µs-2 ms,
with a tail to 32 ms.

60-minute soak on 6.18 from slot C (`ax50/soak.sh 60`, 118 samples, 30 s apart):

- HTTPS: 118/118 ok. PPPoE stayed up, no reboot, no datapath errors, no softnet drops.
- Ping: 117 samples with 0 % loss, one with 6 of 20 lost (14:42, nothing in the router log).
- Download every 5 minutes: 704-871 Mbit/s, average 830.
- MemAvailable: 94 MB at the start, 89 MB at the end.

Plain `reboot` from slot C: back in 84 s on slot C, boot confirmed and re-armed 2 minutes
later, WireGuard peers reconnected without help, 916 Mbit/s on six streams.

Not covered: Wi-Fi with a real client, IPv6, uptime beyond an hour.
