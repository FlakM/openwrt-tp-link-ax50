# AX50 as a PPPoE gateway: measuring and tuning

Measured on a 1 Gbit/s down, ~220 Mbit/s up PPPoE line, wired client.

## Results

| | Software path | PAE hardware offload |
|---|---|---|
| Download, 6 streams | 240-300 Mbit/s | 895-915 Mbit/s |
| Download, 1 stream | 195-290 Mbit/s | 560-900 Mbit/s |
| Router CPU while downloading | 50% softirq | 95% idle |
| Ping to 1.1.1.1 idle / under download | 8 ms / - | 8 ms / 11-13 ms |
| Upload | ~220 Mbit/s | ~220 Mbit/s (line limit) |

## Settings

Apply with `ax50/tune.sh`, verify with `ax50/nettest.sh` from a wired client.

| Setting | Value | Why |
|---|---|---|
| `firewall.defaults.flow_offloading_hw` | 1 | PAE routes and NATs TCP/UDP, including PPPoE |
| `firewall.defaults.flow_offloading` | 1 | required by the above; software fast path for the rest |
| `firewall.wan.mtu_fix` | 1 | clamps MSS to the PPPoE MTU |
| `network.wan.mtu` | 1492 | the BRAS accepts 1492; 1500 (RFC 4638) is refused |
| `network.globals.packet_steering` | 0 | the platform hook sets RPS itself |
| RPS mask on eth0, wan, pppoe-wan, br-lan, lanN | `e` | CPU0 takes the single RX IRQ, CPUs 1-3 do the stack |
| `dhcp.dnsmasq.cachesize` | 10000 | default 1000 evicts on a busy LAN |

RPS is set by `/usr/libexec/platform/packet-steering.sh` in the image.

## How to measure

- **Throughput:** several parallel `curl` downloads of a large file, summed. A
  single stream mostly measures the far end. Browser speed tests overstate
  upload because they count bytes buffered at the sender.
- **Is the router the limit:** watch `/proc/stat` on the router during the
  test. High `softirq` on one CPU means the software path is saturated.
- **Is offload active:** `cat /sys/devices/platform/*datapath*/status`.
  `replace_ok` and `pae_pppoe up/down` must grow while traffic flows.
- **Correctness:** TLS handshakes to many hosts, HTTP/3, a large download with
  a checksum, and a PPPoE reconnect under load. Throughput alone hides broken
  NAT rewrites.
- **Path MTU:** `ping -M do -s 1464 <host>` must pass, `-s 1465` must not. Use a
  host you have not pinged before; the client caches the old path MTU.
- **Latency under load:** ping while downloading. Offloaded flows bypass
  qdiscs, so SQM/CAKE cannot be combined with hardware offload.
- **DNS:** fire 300 parallel queries at the resolver and count answers. A
  resolver rate limit shows up as slow page loads, not as slow downloads.

## Things that looked like router problems but were not

- AdGuard Home `ratelimit` counts per /24, so every LAN client shares one
  bucket. With 100 q/s, page loads stalled on dropped queries. Use 0 on a LAN
  resolver.
- A client that was USB-tethered to a phone keeps a second default route.

## Safe experimenting

- Change runtime state first, `uci commit` only after the tests pass.
- Before a risky change, arm a revert on the router:
  `(sleep 240; [ -e /tmp/ok ] || reboot) &`, then `touch /tmp/ok` once verified.
- Driver builds can be tried from the overlay with `/etc/init.d/grx-modswap`;
  the ROM modules come back if the swap does not finish.

## Not tested

- IPv6 routed offload (no IPv6 on the WAN).
- Offload for stations on the AX50's own radios.
