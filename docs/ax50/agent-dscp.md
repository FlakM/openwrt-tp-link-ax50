# Clearing the agent mark before the ISP (proposal, not applied)

amd-pc marks the SYN of agent connections with a DSCP: 10 claude, 12 opencode, 14 programs started by an
agent. `ax50-scope` reads it on the LAN port. It must not leave the house.

## What was measured (2026-12-22)

- Software path: the mark leaves through `pppoe-wan` unchanged.
- Hardware path: also unchanged. A packet of an offloaded flow, sent with TOS 40 and TTL 2, came back from
  the first ISP hop as ICMP time-exceeded quoting TOS 40.
- nftables never sees offloaded packets, so a firewall rule cannot clear a mark on every packet.

SYNs always cross the CPU, so the rule below is enough as long as only SYNs carry the mark. The kernel
offloads a connection after its handshake, when the host has already stopped marking.

## Change

fw4 loads `/etc/nftables.d/*.nft` inside its table. In `nix_dots`, `packages/ax50-config/default.nix`,
next to `antispoof`:

```nix
agentMark = writeText "30-agent-mark.nft" ''
  chain agent_mark_clear {
  	type filter hook postrouting priority mangle + 1; policy accept;
  	oifname "pppoe-wan" ip dscp { 10, 12, 14 } counter ip dscp set 0 comment "Agent-mark-clear"
  }
'';
```

Then in `routerScript`, after the line that writes `20-antispoof.nft`:

```nix
${file "/etc/nftables.d/30-agent-mark.nft" "644" agentMark}
```

and add `/etc/nftables.d/30-agent-mark.nft` to the `/etc/sysupgrade.conf` loop. Apply with
`nix run .#ax50-apply`; it reloads the firewall because the file is new.

The rule passed `nft -c` on the router; it was not loaded. It also clears 10, 12 and 14 (AF11, AF12, AF13)
set by any other device, on CPU-path packets only.

Check: `curl --ip-tos 40 http://1.1.1.1/` from amd-pc, then on the router
`nft list chain inet fw4 agent_mark_clear` shows the counter above zero.

## Rollback

```sh
ssh root@192.168.0.1 'rm /etc/nftables.d/30-agent-mark.nft && fw4 -q reload'
```

Remove the Nix lines too, or the next apply brings the file back. `ax50-apply` rolls back `/etc/config`
only, not this file.

## If every packet were marked

The engine would have to rewrite the header. The vendor driver (`gsw_pae.c`) does it per session: `val[9]`
bits 0-5 hold the new DSCP and `val[12]` bit 8 turns remarking on. In `grx500_pae_session_add()` that
would be `BIT(8)` in `prog.val[12]` for flows leaving through the WAN, with `val[9]` left at 0. It needs a
new driver module and is untested.
