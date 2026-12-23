// SPDX-License-Identifier: GPL-2.0
// What hogs a CPU: softirq runs longer than slow_ns and work items longer than 10 * slow_ns.
// Work items may sleep, so a long one is a hint, not proof of a busy CPU.
//   work_time: per work function, runs, total and longest time
//   stalls:    single long runs (queue, read by ax50-scope)
#include "ax50.bpf.h"

const volatile __u64 slow_ns = 5000000;

struct softirq_ctx {
	__u64 common;
	__u32 vec;
};

struct work_ctx {
	__u64 common;
	__u32 work;
	__u32 function;
};

struct stall {
	__u32 kind; /* 0 softirq, 1 work item */
	__u32 what; /* vector or function address */
	__u32 cpu;
	__u32 usec;
};

struct work_stat {
	__u64 runs;
	__u64 total_ns;
	__u64 max_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 16);
	__type(key, __u32);
	__type(value, __u64);
} softirq_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, __u64);
} work_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct work_stat);
} work_time SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 256);
	__type(value, struct stall);
} stalls SEC(".maps");

static __always_inline void report(__u32 kind, __u32 what, __u64 ns)
{
	struct stall ev = {
		.kind = kind, .what = what, .cpu = bpf_get_smp_processor_id(), .usec = ns / 1000,
	};

	bpf_map_push_elem(&stalls, &ev, BPF_EXIST);
}

SEC("tracepoint/irq/softirq_entry")
int on_softirq(struct softirq_ctx *ctx)
{
	__u32 vec = ctx->vec;
	__u64 now = bpf_ktime_get_ns();

	bpf_map_update_elem(&softirq_start, &vec, &now, BPF_ANY);
	return 0;
}

SEC("tracepoint/irq/softirq_exit")
int on_softirq_exit(struct softirq_ctx *ctx)
{
	__u32 vec = ctx->vec;
	__u64 *ts = bpf_map_lookup_elem(&softirq_start, &vec), ns;

	if (!ts || !*ts)
		return 0;
	ns = bpf_ktime_get_ns() - *ts;
	*ts = 0;
	if (ns > slow_ns)
		report(0, vec, ns);
	return 0;
}

SEC("tracepoint/workqueue/workqueue_execute_start")
int on_work(struct work_ctx *ctx)
{
	__u32 work = ctx->work;
	__u64 now = bpf_ktime_get_ns();

	bpf_map_update_elem(&work_start, &work, &now, BPF_ANY);
	return 0;
}

SEC("tracepoint/workqueue/workqueue_execute_end")
int on_work_end(struct work_ctx *ctx)
{
	__u32 work = ctx->work, fn = ctx->function;
	__u64 *ts = bpf_map_lookup_elem(&work_start, &work), ns;
	struct work_stat *s;

	if (!ts)
		return 0;
	ns = bpf_ktime_get_ns() - *ts;
	bpf_map_delete_elem(&work_start, &work);
	s = bpf_map_lookup_elem(&work_time, &fn);
	if (s) {
		__sync_fetch_and_add(&s->runs, 1);
		__sync_fetch_and_add(&s->total_ns, ns);
		if (ns > s->max_ns)
			s->max_ns = ns;
	} else {
		struct work_stat first = { .runs = 1, .total_ns = ns, .max_ns = ns };

		bpf_map_update_elem(&work_time, &fn, &first, BPF_ANY);
	}
	if (ns > 10 * slow_ns)
		report(1, fn, ns);
	return 0;
}
