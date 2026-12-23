// SPDX-License-Identifier: GPL-2.0
// DNS totals per client and, for the addresses in `allowed` only, connections by destination.
// Hardware-offloaded packets never get here, but handshakes, FINs and the first packets after an idle
// period do, and their TCP sequence numbers tell how many bytes went past in between.
//   dns_clients: per client, queries and answers by result
//   pending:     queries without an answer yet; the name is stored for allowed clients only
//   conns:       open connections of allowed clients
//   dests:       per client, server, agent class and protocol: connections, latency, bytes
//   events:      raw DNS answers and TLS ClientHellos of allowed clients, for the host names
#include "ax50.bpf.h"

#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_ACK 0x10
#define PAYLOAD 1440
#define MAX_JUMP (3U << 30)

enum { EVENT_DNS, EVENT_HELLO };

struct dns_key {
	__u32 client;
	__u32 server;
	__u16 port;
	__u16 id;
};

struct client_query {
	__u64 ts;
	__u8 name[64];
};

struct dns_client {
	__u64 queries;
	__u64 ok;
	__u64 nxdomain;
	__u64 error;
};

struct conn {
	__u64 syn;
	__u64 synack;
	__u32 isn;
	__u32 up;
	__u32 down;
	__u8 cls;
	__u8 retried;
	__u8 established;
	__u8 pad;
};

struct dest_key {
	__u32 client;
	__u32 server;
	__u8 cls;
	__u8 proto;
	__u8 pad[2];
};

struct dest {
	__u64 conns;
	__u64 rtt_us;
	__u64 rtt_count;
	__u64 up;
	__u64 down;
	__u64 hw_up;
	__u64 hw_down;
};

/* data sits at 4 mod 8 on purpose: see rd_words() for what an 8-byte aligned copy does here */
struct event {
	__u32 client;
	__u32 server;
	__u16 kind;
	__u16 len;
	__u8 data[PAYLOAD];
};

struct session {
	struct flow flow;
	__u32 down;
	__u32 packets;
};

struct pae_call {
	__u32 a;
	__u32 b;
};

struct mips32_pt_regs {
	__u32 pad0[8];
	__u32 regs[32];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u32);
} allowed SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct dns_client);
} dns_clients SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 512);
	__type(key, struct dns_key);
	__type(value, struct client_query);
} pending SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2048);
	__type(key, struct flow);
	__type(value, struct conn);
} conns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct dest_key);
	__type(value, struct dest);
} dests SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, struct session);
} sessions SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, __u32);
	__type(value, struct pae_call);
} pae_calls SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 64);
	__type(value, struct event);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct event);
} scratch SEC(".maps");

static __always_inline int is_private(__u32 ip)
{
	return ip >> 24 == 10 || ip >> 24 == 127 || ip >> 16 == 0xc0a8 || ip >> 20 == 0xac1 ||
	       ip >> 22 == (0x64400000 >> 22) || ip >> 28 >= 0xe;
}

/* DSCP set by the workstation: 10 claude, 12 opencode, 14 started by an agent */
static __always_inline __u8 agent_class(__u32 ip)
{
	__u8 dscp = rd16(ip) >> 2 & 0x3f;

	return dscp == 10 || dscp == 12 || dscp == 14 ? dscp : 0;
}

static __always_inline void push_event(__u32 kind, __u32 client, __u32 server, __u32 data, __u32 len)
{
	__u32 zero = 0;
	struct event *ev = bpf_map_lookup_elem(&scratch, &zero);

	if (!ev)
		return;
	if (len > PAYLOAD)
		len = PAYLOAD;
	ev->client = client;
	ev->server = server;
	ev->kind = kind;
	ev->len = len;
	if (!bpf_probe_read_kernel(ev->data, len, (void *)(unsigned long)data))
		bpf_map_push_elem(&events, ev, 0);
}

static __always_inline struct dest *dest_of(const struct flow *f, __u8 cls)
{
	struct dest_key key = { .client = f->saddr, .server = f->daddr, .cls = cls, .proto = f->proto };
	struct dest zero = {}, *d = bpf_map_lookup_elem(&dests, &key);

	if (d)
		return d;
	bpf_map_update_elem(&dests, &key, &zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&dests, &key);
}

/* moves *seen forward to seq and returns the distance; 0 for old or implausible numbers */
static __always_inline __u32 advance(__u32 *seen, __u32 seq)
{
	__u32 delta = seq - *seen;

	if (!delta || delta > MAX_JUMP)
		return 0;
	*seen = seq;
	return delta;
}

static __always_inline void on_dns_query(const struct flow *f, __u32 l4)
{
	struct dns_key key = { .client = f->saddr, .server = f->daddr, .port = f->sport, .id = rd16(l4 + 8) };
	struct dns_client zero = {}, *c;
	struct client_query q = { .ts = bpf_ktime_get_ns() };

	/* odroid also asks public resolvers on behalf of the household: names only from our own resolver */
	if (is_private(f->daddr) && bpf_map_lookup_elem(&allowed, &key.client))
		rd_words((__u32 *)q.name, l4 + 20, 16);
	if (bpf_map_update_elem(&pending, &key, &q, BPF_NOEXIST))
		return;
	c = bpf_map_lookup_elem(&dns_clients, &key.client);
	if (!c) {
		bpf_map_update_elem(&dns_clients, &key.client, &zero, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&dns_clients, &key.client);
	}
	if (c)
		__sync_fetch_and_add(&c->queries, 1);
}

static __always_inline void on_dns_answer(const struct flow *f, __u32 l4)
{
	struct dns_key key = { .client = f->daddr, .server = f->saddr, .port = f->dport, .id = rd16(l4 + 8) };
	struct dns_client *c;
	__u32 rcode = rd16(l4 + 10) & 0xf, len = rd16(l4 + 4);

	/* the same answer passes the bridge and the port; the first one removes the query */
	if (bpf_map_delete_elem(&pending, &key))
		return;
	c = bpf_map_lookup_elem(&dns_clients, &key.client);
	if (c)
		__sync_fetch_and_add(rcode == 0 ? &c->ok : rcode == 3 ? &c->nxdomain : &c->error, 1);
	if (len > 8 && is_private(key.server) && bpf_map_lookup_elem(&allowed, &key.client))
		push_event(EVENT_DNS, key.client, key.server, l4 + 8, len - 8);
}

static __always_inline void on_syn(const struct flow *f, __u32 isn, __u8 cls)
{
	struct conn first = { .syn = bpf_ktime_get_ns(), .isn = isn, .up = isn + 1, .cls = cls };
	struct conn *c = bpf_map_lookup_elem(&conns, f);
	struct dest *d;

	if (c && c->isn == isn) {
		c->retried = 1;
		return;
	}
	bpf_map_update_elem(&conns, f, &first, BPF_ANY);
	d = dest_of(f, cls);
	if (d)
		__sync_fetch_and_add(&d->conns, 1);
}

/* f is client to server; from_client says which way this packet went */
static __always_inline void on_tcp(const struct flow *f, __u32 ip, __u32 l4, int from_client)
{
	__u32 seq = rd32(l4 + 4), ack = rd32(l4 + 8), offset_flags = rd16(l4 + 12);
	__s32 len = rd16(ip + 2) - (l4 - ip) - (offset_flags >> 12) * 4;
	struct conn *c;
	struct dest *d;
	__u32 up, down;

	if (from_client && (offset_flags & (TH_SYN | TH_ACK)) == TH_SYN) {
		on_syn(f, seq, agent_class(ip));
		return;
	}
	c = bpf_map_lookup_elem(&conns, f);
	if (!c)
		return;
	if (offset_flags & TH_SYN) {
		if (from_client || c->synack || ack != c->isn + 1)
			return;
		c->synack = bpf_ktime_get_ns();
		c->down = seq + 1;
		/* after a retransmitted SYN it is unknown which one was answered */
		if (!c->retried && (d = dest_of(f, c->cls))) {
			__sync_fetch_and_add(&d->rtt_us, (c->synack - c->syn) / 1000);
			__sync_fetch_and_add(&d->rtt_count, 1);
		}
		return;
	}
	if (!c->synack || len < 0)
		return;
	/* a reset that refuses the connection carries made-up numbers */
	if (offset_flags & TH_RST && (!c->established || !seq))
		return;
	c->established = 1;
	seq += len;
	up = from_client ? advance(&c->up, seq) : 0;
	down = from_client ? 0 : advance(&c->down, seq);
	if (offset_flags & TH_ACK) {
		if (from_client)
			down = advance(&c->down, ack);
		else
			up = advance(&c->up, ack);
	}
	if ((up || down) && (d = dest_of(f, c->cls))) {
		__sync_fetch_and_add(&d->up, up);
		__sync_fetch_and_add(&d->down, down);
	}
	if (from_client && f->dport == 443 && len > 64) {
		__u32 payload = l4 + (offset_flags >> 12) * 4;

		/* TLS handshake record holding a ClientHello */
		if (rd16(payload) == 0x1603 && rd16(payload + 5) >> 8 == 1)
			push_event(EVENT_HELLO, f->saddr, f->daddr, payload, len);
	}
}

static __always_inline void on_udp(const struct flow *f, __u32 ip)
{
	struct conn first = { .syn = bpf_ktime_get_ns(), .cls = agent_class(ip) };
	struct dest *d;

	if (bpf_map_update_elem(&conns, f, &first, BPF_NOEXIST))
		return;
	d = dest_of(f, first.cls);
	if (d)
		__sync_fetch_and_add(&d->conns, 1);
}

SEC("tracepoint/net/netif_receive_skb")
int on_client_rx(struct net_dev_ctx *ctx)
{
	struct flow f = {};
	char dev[4] = {};
	__u32 ip, l4;

	bpf_probe_read_kernel_str(dev, sizeof(dev), (void *)ctx + (ctx->name_loc & 0xffff));
	if (dev[0] != 'l' || dev[1] != 'a' || dev[2] != 'n')
		return 0;
	ip = rx_ipv4(ctx->skbaddr);
	if (!ip)
		return 0;
	l4 = parse_ipv4(ip, &f);
	if (!l4 || !f.dport)
		return 0;
	if (f.proto == IPPROTO_UDP && f.dport == 53) {
		on_dns_query(&f, l4);
		return 0;
	}
	if (is_private(f.daddr) || !bpf_map_lookup_elem(&allowed, &f.saddr))
		return 0;
	if (f.proto == IPPROTO_TCP)
		on_tcp(&f, ip, l4, 1);
	else if (f.proto == IPPROTO_UDP)
		on_udp(&f, ip);
	return 0;
}

SEC("tracepoint/net/net_dev_queue")
int on_client_tx(struct net_dev_ctx *ctx)
{
	struct flow f = {}, up = {};
	__u32 ip, l4;

	if (rd16(ctx->skbaddr + SKB_PROTOCOL) != ETH_P_IP)
		return 0;
	ip = net_header(ctx->skbaddr);
	l4 = parse_ipv4(ip, &f);
	if (!l4)
		return 0;
	if (f.proto == IPPROTO_UDP && f.sport == 53) {
		on_dns_answer(&f, l4);
		return 0;
	}
	if (f.proto != IPPROTO_TCP || is_private(f.saddr) || !bpf_map_lookup_elem(&allowed, &f.daddr))
		return 0;
	up.saddr = f.daddr;
	up.daddr = f.saddr;
	up.sport = f.dport;
	up.dport = f.sport;
	up.proto = f.proto;
	on_tcp(&up, ip, l4, 0);
	return 0;
}

static __always_inline void remember(__u32 a, __u32 b)
{
	__u32 tid = bpf_get_current_pid_tgid();
	struct pae_call call = { a, b };

	bpf_map_update_elem(&pae_calls, &tid, &call, BPF_ANY);
}

static __always_inline int recall(struct pae_call *call)
{
	__u32 tid = bpf_get_current_pid_tgid();
	struct pae_call *saved = bpf_map_lookup_elem(&pae_calls, &tid);

	if (!saved)
		return 0;
	*call = *saved;
	bpf_map_delete_elem(&pae_calls, &tid);
	return 1;
}

SEC("kprobe/grx500_pae_session_add")
int on_session_add(struct mips32_pt_regs *ctx)
{
	remember(ctx->regs[5], ctx->regs[6]);
	return 0;
}

/* struct grx500_pae_flow: src_ip 4, dst_ip 20, src_port 36, dst_port 38, ext_id 40, nat_ip 48, nat_port 64, dir 92 */
SEC("kretprobe/grx500_pae_session_add")
int on_session_added(struct mips32_pt_regs *ctx)
{
	struct pae_call call;
	struct session s = {};
	struct conn unknown = {};
	__u32 flow, idx, ext;

	if (!recall(&call) || ctx->regs[2])
		return 0;
	flow = call.a;
	idx = rd16(call.b);
	ext = rd32(flow + 40) >> 24;
	s.flow.proto = ext == 100 ? IPPROTO_UDP : IPPROTO_TCP;
	s.down = !(rd32(flow + 92) >> 24);
	if (s.down) {
		s.flow.saddr = rd32(flow + 48);
		s.flow.sport = rd16(flow + 64);
		s.flow.daddr = rd32(flow + 4);
		s.flow.dport = rd16(flow + 36);
	} else {
		s.flow.saddr = rd32(flow + 4);
		s.flow.sport = rd16(flow + 36);
		s.flow.daddr = rd32(flow + 20);
		s.flow.dport = rd16(flow + 38);
	}
	if (is_private(s.flow.daddr) || !bpf_map_lookup_elem(&allowed, &s.flow.saddr)) {
		bpf_map_delete_elem(&sessions, &idx);
		return 0;
	}
	/* a connection older than this program: no class and no byte count, but its packets count */
	bpf_map_update_elem(&conns, &s.flow, &unknown, BPF_NOEXIST);
	bpf_map_update_elem(&sessions, &idx, &s, BPF_ANY);
	return 0;
}

SEC("kprobe/grx500_pae_session_hit_stats")
int on_session_stats(struct mips32_pt_regs *ctx)
{
	/* the fifth argument is on the stack */
	remember(ctx->regs[5] & 0xffff, rd32(ctx->regs[29] + 16));
	return 0;
}

/* The engine counts packets since the session was added; the driver's attempt to clear it has no effect. */
SEC("kretprobe/grx500_pae_session_hit_stats")
int on_session_stats_done(struct mips32_pt_regs *ctx)
{
	struct pae_call call;
	struct session *s;
	struct conn *c;
	struct dest *d;
	__u32 now, new;

	if (!recall(&call) || ctx->regs[2] || !call.b)
		return 0;
	s = bpf_map_lookup_elem(&sessions, &call.a);
	if (!s)
		return 0;
	now = rd32(call.b);
	new = now >= s->packets ? now - s->packets : now;
	s->packets = now;
	c = bpf_map_lookup_elem(&conns, &s->flow);
	if (!new || !c)
		return 0;
	d = dest_of(&s->flow, c->cls);
	if (d)
		__sync_fetch_and_add(s->down ? &d->hw_down : &d->hw_up, new);
	return 0;
}
