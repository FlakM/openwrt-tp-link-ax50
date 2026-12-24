/* SPDX-License-Identifier: GPL-2.0 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM grx500_pae

#if !defined(_TRACE_GRX500_PAE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _TRACE_GRX500_PAE_H

#include <linux/grx500-pae.h>
#include <linux/tracepoint.h>

/* The fields are read by eBPF programs without BTF (ax50/bpf): keep their order. */
TRACE_EVENT(grx500_pae_session_add,
	TP_PROTO(const struct grx500_pae_flow *flow, u16 idx, int ret, u32 us),
	TP_ARGS(flow, idx, ret, us),
	TP_STRUCT__entry(
		__field(int, ret)
		__field(u32, us)
		__field(u32, src_ip)
		__field(u32, dst_ip)
		__field(u32, nat_ip)
		__field(u16, src_port)
		__field(u16, dst_port)
		__field(u16, nat_port)
		__field(u16, idx)
		__field(u8, ext_id)
		__field(u8, dir)
		__field(u8, is_ipv6)
	),
	TP_fast_assign(
		__entry->ret = ret;
		__entry->us = us;
		__entry->src_ip = flow->src_ip[0];
		__entry->dst_ip = flow->dst_ip[0];
		__entry->nat_ip = flow->nat_ip[0];
		__entry->src_port = flow->src_port;
		__entry->dst_port = flow->dst_port;
		__entry->nat_port = flow->nat_port;
		__entry->idx = idx;
		__entry->ext_id = flow->ext_id;
		__entry->dir = flow->dir;
		__entry->is_ipv6 = flow->is_ipv6;
	),
	TP_printk("idx=%u ret=%d us=%u %pI4:%u > %pI4:%u nat %pI4:%u ext=%u dir=%u v6=%u",
		  __entry->idx, __entry->ret, __entry->us,
		  &__entry->src_ip, __entry->src_port, &__entry->dst_ip, __entry->dst_port,
		  &__entry->nat_ip, __entry->nat_port, __entry->ext_id, __entry->dir,
		  __entry->is_ipv6)
);

TRACE_EVENT(grx500_pae_session_stats,
	TP_PROTO(u16 idx, u32 packets, bool hit),
	TP_ARGS(idx, packets, hit),
	TP_STRUCT__entry(
		__field(u32, packets)
		__field(u16, idx)
		__field(u8, hit)
	),
	TP_fast_assign(
		__entry->packets = packets;
		__entry->idx = idx;
		__entry->hit = hit;
	),
	TP_printk("idx=%u packets=%u hit=%u", __entry->idx, __entry->packets, __entry->hit)
);

#endif

#include <trace/define_trace.h>
