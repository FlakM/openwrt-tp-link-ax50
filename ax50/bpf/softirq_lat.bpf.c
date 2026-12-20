// SPDX-License-Identifier: GPL-2.0
// Softirq run-time histogram: hist[vec * 32 + log2(usec)]
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct softirq_ctx {
	__u64 common;
	__u32 vec;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 16 * 32);
	__type(key, __u32);
	__type(value, __u64);
} hist SEC(".maps");

SEC("tracepoint/irq/softirq_entry")
int on_entry(struct softirq_ctx *ctx)
{
	__u32 vec = ctx->vec;
	__u64 now = bpf_ktime_get_ns();

	bpf_map_update_elem(&start, &vec, &now, BPF_ANY);
	return 0;
}

SEC("tracepoint/irq/softirq_exit")
int on_exit(struct softirq_ctx *ctx)
{
	__u32 vec = ctx->vec, key, bucket = 0;
	__u64 *ts, *slot, us;

	ts = bpf_map_lookup_elem(&start, &vec);
	if (!ts || !*ts)
		return 0;
	us = (bpf_ktime_get_ns() - *ts) / 1000;
	*ts = 0;
	for (int i = 0; i < 31 && us > 1; i++, us >>= 1)
		bucket++;
	key = vec * 32 + bucket;
	slot = bpf_map_lookup_elem(&hist, &key);
	if (slot)
		__sync_fetch_and_add(slot, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
