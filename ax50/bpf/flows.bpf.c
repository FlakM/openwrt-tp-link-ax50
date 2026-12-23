// SPDX-License-Identifier: GPL-2.0
// IPv4 flows handled by the CPU, per ingress port. A busy flow here is one the PAE does not carry.
#include "ax50.bpf.h"

struct flow_key {
	struct flow flow;
	char dev[8];
};

struct flow_val {
	__u64 packets;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct flow_val);
} flows SEC(".maps");

SEC("tracepoint/net/netif_receive_skb")
int on_rx(struct net_dev_ctx *ctx)
{
	struct flow_key key = {};
	struct flow_val val = { .packets = 1, .bytes = ctx->len }, *v;
	__u32 ip;

	bpf_probe_read_kernel_str(key.dev, sizeof(key.dev), (void *)ctx + (ctx->name_loc & 0xffff));
	/* bridges and PPP pass up packets already counted on the physical port */
	if ((key.dev[0] == 'b' && key.dev[1] == 'r' && key.dev[2] == '-') ||
	    (key.dev[0] == 'p' && key.dev[1] == 'p' && key.dev[2] == 'p'))
		return 0;
	ip = rx_ipv4(ctx->skbaddr);
	if (!ip || !parse_ipv4(ip, &key.flow))
		return 0;
	v = bpf_map_lookup_elem(&flows, &key);
	if (v) {
		__sync_fetch_and_add(&v->packets, 1);
		__sync_fetch_and_add(&v->bytes, ctx->len);
	} else {
		bpf_map_update_elem(&flows, &key, &val, BPF_ANY);
	}
	return 0;
}
