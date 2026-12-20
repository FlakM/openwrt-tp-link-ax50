// SPDX-License-Identifier: GPL-2.0
// What still reaches the CPU, and how the hardware NAT table is programmed.
//   cpu_path: per CPU and device, packets and bytes entering the software path
//   pae_ret:  return codes of grx500_pae_session_add (0 = flow bound in hardware)
//   pae_lat:  log2(usec) histogram of grx500_pae_session_add run time
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// 32-bit kernel: pointers and longs are 4 bytes, so kernel layouts are spelled out.
struct netif_rx_ctx {
	__u64 common;
	__u32 skbaddr;
	__u32 len;
	__u32 name_loc;
};

struct mips32_pt_regs {
	__u32 pad0[8];
	__u32 regs[32];
};

struct count {
	__u64 packets;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 32);
	__type(key, char[16]);
	__type(value, struct count);
} cpu_path SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u64);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, __s32);
	__type(value, __u64);
} pae_ret SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 32);
	__type(key, __u32);
	__type(value, __u64);
} pae_lat SEC(".maps");

static void bump(void *map, const void *key)
{
	__u64 one = 1, *slot = bpf_map_lookup_elem(map, key);

	if (slot)
		__sync_fetch_and_add(slot, 1);
	else
		bpf_map_update_elem(map, key, &one, BPF_NOEXIST);
}

SEC("tracepoint/net/netif_receive_skb")
int on_rx(struct netif_rx_ctx *ctx)
{
	struct count zero = {}, *c;
	char dev[16] = {};

	bpf_probe_read_kernel_str(dev, sizeof(dev), (void *)ctx + (ctx->name_loc & 0xffff));
	c = bpf_map_lookup_elem(&cpu_path, dev);
	if (!c) {
		bpf_map_update_elem(&cpu_path, dev, &zero, BPF_NOEXIST);
		c = bpf_map_lookup_elem(&cpu_path, dev);
		if (!c)
			return 0;
	}
	c->packets++;
	c->bytes += ctx->len;
	return 0;
}

SEC("kprobe/grx500_pae_session_add")
int on_add(void *ctx)
{
	__u32 tid = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();

	bpf_map_update_elem(&start, &tid, &now, BPF_ANY);
	return 0;
}

SEC("kretprobe/grx500_pae_session_add")
int on_add_ret(struct mips32_pt_regs *ctx)
{
	__u32 tid = bpf_get_current_pid_tgid(), bucket = 0;
	__s32 ret = ctx->regs[2];
	__u64 *ts = bpf_map_lookup_elem(&start, &tid), us;

	bump(&pae_ret, &ret);
	if (!ts)
		return 0;
	us = (bpf_ktime_get_ns() - *ts) / 1000;
	bpf_map_delete_elem(&start, &tid);
	for (int i = 0; i < 31 && us > 1; i++, us >>= 1)
		bucket++;
	bump(&pae_lat, &bucket);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
