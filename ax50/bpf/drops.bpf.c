// SPDX-License-Identifier: GPL-2.0
// Packets the kernel dropped: why (skb_drop_reason), where (code address), and the last flow hit.
#include "ax50.bpf.h"

struct kfree_skb_ctx {
	__u64 common;
	__u32 skbaddr;
	__u32 location;
	__u32 rx_sk;
	__u16 protocol;
	__u32 reason;
};

struct drop_key {
	__u32 reason;
	__u32 location;
	__u32 iif;
	__u32 protocol;
};

struct drop_val {
	__u64 count;
	struct flow last;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 512);
	__type(key, struct drop_key);
	__type(value, struct drop_val);
} drops SEC(".maps");

SEC("tracepoint/skb/kfree_skb")
int on_drop(struct kfree_skb_ctx *ctx)
{
	__u32 skb = ctx->skbaddr;
	struct drop_key key = {
		.reason = ctx->reason,
		.location = ctx->location,
		.iif = rd32(skb + SKB_SKB_IIF),
		.protocol = ctx->protocol,
	};
	struct drop_val val = { .count = 1 }, *v;

	if (ctx->protocol == ETH_P_IP)
		parse_ipv4(net_header(skb), &val.last);
	v = bpf_map_lookup_elem(&drops, &key);
	if (v) {
		__sync_fetch_and_add(&v->count, 1);
		v->last = val.last;
	} else {
		bpf_map_update_elem(&drops, &key, &val, BPF_ANY);
	}
	return 0;
}
