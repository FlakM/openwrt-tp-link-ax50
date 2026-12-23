// SPDX-License-Identifier: GPL-2.0
// DNS over UDP/53 seen by the router: time from query to answer, slow answers, unanswered queries.
// Leg 0: query received from a client. Leg 1: query sent by the router (dnsmasq to its upstream).
//   dns_hist: hist[leg * 32 + log2(usec)]
//   pending:  queries without an answer yet
//   slow:     answers slower than slow_ns (queue, read by ax50-scope)
#include "ax50.bpf.h"

const volatile __u64 slow_ns = 200000000;

struct dns_key {
	__u32 client;
	__u32 server;
	__u16 port;
	__u16 id;
};

struct dns_query {
	__u64 ts;
	__u32 leg;
	__u32 name[11]; /* wire format: length-prefixed labels */
};

struct dns_slow {
	struct dns_key key;
	__u32 usec;
	struct dns_query query;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct dns_key);
	__type(value, struct dns_query);
} pending SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * 32);
	__type(key, __u32);
	__type(value, __u64);
} dns_hist SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 256);
	__type(value, struct dns_slow);
} slow SEC(".maps");

static __always_inline int on_packet(__u32 ip, __u32 leg)
{
	struct flow f = {};
	struct dns_key key = {};
	struct dns_query *q;
	__u32 l4 = parse_ipv4(ip, &f), slot, bucket = 0;
	__u64 now, us, *n;

	if (!l4 || f.proto != IPPROTO_UDP)
		return 0;
	now = bpf_ktime_get_ns();
	key.id = rd16(l4 + 8);
	if (f.dport == 53) {
		struct dns_query query = { .ts = now, .leg = leg };

		key.client = f.saddr;
		key.server = f.daddr;
		key.port = f.sport;
		rd_words(query.name, l4 + 20, 11);
		bpf_map_update_elem(&pending, &key, &query, BPF_NOEXIST);
		return 0;
	}
	if (f.sport != 53)
		return 0;
	key.client = f.daddr;
	key.server = f.saddr;
	key.port = f.dport;
	q = bpf_map_lookup_elem(&pending, &key);
	if (!q)
		return 0;
	us = (now - q->ts) / 1000;
	if (now - q->ts > slow_ns) {
		struct dns_slow ev = { .key = key, .usec = us, .query = *q };

		bpf_map_push_elem(&slow, &ev, BPF_EXIST);
	}
	leg = q->leg & 1;
	bpf_map_delete_elem(&pending, &key);
	for (int i = 0; i < 31 && us > 1; i++, us >>= 1)
		bucket++;
	slot = leg * 32 + bucket;
	n = bpf_map_lookup_elem(&dns_hist, &slot);
	if (n)
		__sync_fetch_and_add(n, 1);
	return 0;
}

SEC("tracepoint/net/netif_receive_skb")
int on_dns_rx(struct net_dev_ctx *ctx)
{
	__u32 ip = rx_ipv4(ctx->skbaddr);

	return ip ? on_packet(ip, 0) : 0;
}

SEC("tracepoint/net/net_dev_queue")
int on_dns_tx(struct net_dev_ctx *ctx)
{
	if (rd16(ctx->skbaddr + SKB_PROTOCOL) != ETH_P_IP)
		return 0;
	return on_packet(net_header(ctx->skbaddr), 1);
}
