// SPDX-License-Identifier: GPL-2.0
// Passive latency from TCP handshakes. The first packets of every connection cross the CPU before
// the flow is offloaded, so each new connection measures both halves of its path at the router:
//   SYN from the client .. SYN-ACK from the WAN:  internet side
//   SYN-ACK .. ACK from the client:               LAN side (Wi-Fi or cable, plus the client itself)
// NAT rewrites addresses but not sequence numbers, so handshakes are matched on those.
//   rtt:     per client and side, log2(usec) histogram and sum
//   syns:    per client, SYNs, retransmitted SYNs and completed handshakes
//   knocks:  unsolicited SYNs from the internet by destination port
#include "ax50.bpf.h"

#define TH_FLAGS 0x17 /* FIN SYN RST ACK */
#define TH_SYN 0x02
#define TH_ACK 0x10

struct hs_key {
	__u32 server;
	__u32 isn; /* the client's initial sequence number */
	__u32 port;
};

struct hs {
	__u64 syn;
	__u64 synack;
	__u32 client;
	__u32 retries;
};

struct rtt_key {
	__u32 client;
	__u32 side; /* 0 internet, 1 LAN */
};

struct rtt_val {
	__u64 sum_us;
	__u64 bucket[24];
};

struct syn_val {
	__u64 syns;
	__u64 retries;
	__u64 done;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2048);
	__type(key, struct hs_key);
	__type(value, struct hs);
} handshakes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, struct rtt_key);
	__type(value, struct rtt_val);
} rtt SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 128);
	__type(key, __u32);
	__type(value, struct syn_val);
} syns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2048);
	__type(key, __u32);
	__type(value, __u64);
} knocks SEC(".maps");

/* new map entries start from here: keeps a zeroed rtt_val off the 512-byte stack */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct rtt_val);
} rtt_zero SEC(".maps");

static __always_inline void sample(__u32 client, __u32 side, __u64 ns)
{
	struct rtt_key key = { .client = client, .side = side };
	struct rtt_val *v = bpf_map_lookup_elem(&rtt, &key);
	__u64 us = ns / 1000, left = us;
	__u32 bucket = 0, zero = 0;

	if (!v) {
		v = bpf_map_lookup_elem(&rtt_zero, &zero);
		if (!v)
			return;
		bpf_map_update_elem(&rtt, &key, v, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&rtt, &key);
		if (!v)
			return;
	}
	for (int i = 0; i < 23 && left > 1; i++, left >>= 1)
		bucket++;
	if (bucket > 23)
		return;
	__sync_fetch_and_add(&v->sum_us, us);
	__sync_fetch_and_add(&v->bucket[bucket], 1);
}

static __always_inline struct syn_val *client_syns(__u32 client)
{
	struct syn_val zero = {}, *v = bpf_map_lookup_elem(&syns, &client);

	if (v)
		return v;
	bpf_map_update_elem(&syns, &client, &zero, BPF_NOEXIST);
	return bpf_map_lookup_elem(&syns, &client);
}

static __always_inline void on_syn(struct flow *f, __u32 seq, int wan, __u64 now)
{
	struct hs_key key = { .server = f->daddr, .isn = seq, .port = f->dport };
	struct hs first = { .syn = now, .client = f->saddr }, *hs;
	struct syn_val *s;

	if (wan) {
		__u32 port = f->dport;
		__u64 one = 1, *n = bpf_map_lookup_elem(&knocks, &port);

		if (n)
			__sync_fetch_and_add(n, 1);
		else
			bpf_map_update_elem(&knocks, &port, &one, BPF_ANY);
		return;
	}
	s = client_syns(f->saddr);
	hs = bpf_map_lookup_elem(&handshakes, &key);
	if (hs) {
		hs->retries++;
		if (s)
			__sync_fetch_and_add(&s->retries, 1);
		return;
	}
	if (s)
		__sync_fetch_and_add(&s->syns, 1);
	bpf_map_update_elem(&handshakes, &key, &first, BPF_ANY);
}

SEC("tracepoint/net/netif_receive_skb")
int on_tcp(struct net_dev_ctx *ctx)
{
	struct flow f = {};
	struct hs_key key = {};
	struct syn_val *s;
	struct hs *hs;
	char dev[4] = {};
	__u32 ip, l4, flags;
	__u64 now;
	int wan;

	/* handshake packets are small; skip bulk traffic before parsing it */
	if (ctx->len > 128)
		return 0;
	bpf_probe_read_kernel_str(dev, sizeof(dev), (void *)ctx + (ctx->name_loc & 0xffff));
	wan = dev[0] == 'w' && dev[1] == 'a' && dev[2] == 'n';
	if (!wan && !(dev[0] == 'l' && dev[1] == 'a' && dev[2] == 'n'))
		return 0;
	ip = rx_ipv4(ctx->skbaddr);
	if (!ip)
		return 0;
	l4 = parse_ipv4(ip, &f);
	if (!l4 || f.proto != IPPROTO_TCP)
		return 0;
	now = bpf_ktime_get_ns();
	flags = rd16(l4 + 12) & TH_FLAGS;
	if (flags == TH_SYN) {
		on_syn(&f, rd32(l4 + 4), wan, now);
		return 0;
	}
	if (flags == (TH_SYN | TH_ACK) && wan) {
		key.server = f.saddr;
		key.port = f.sport;
		key.isn = rd32(l4 + 8) - 1;
		hs = bpf_map_lookup_elem(&handshakes, &key);
		if (!hs || hs->synack)
			return 0;
		hs->synack = now;
		/* after a retransmitted SYN it is unknown which one was answered */
		if (!hs->retries)
			sample(hs->client, 0, now - hs->syn);
		return 0;
	}
	if (flags == TH_ACK && !wan) {
		__u32 client;
		__u64 synack;

		key.server = f.daddr;
		key.port = f.dport;
		key.isn = rd32(l4 + 4) - 1;
		hs = bpf_map_lookup_elem(&handshakes, &key);
		if (!hs || !hs->synack)
			return 0;
		client = hs->client;
		synack = hs->synack;
		bpf_map_delete_elem(&handshakes, &key);
		sample(client, 1, now - synack);
		s = client_syns(client);
		if (s)
			__sync_fetch_and_add(&s->done, 1);
	}
	return 0;
}
