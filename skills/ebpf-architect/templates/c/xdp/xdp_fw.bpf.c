// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* XDP firewall: drop IPv4 sources that match a CIDR deny list, count packets per source. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "xdp_fw.h"

#define ETH_P_IP   0x0800
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8

/* Own name: vmlinux.h may already define struct vlan_hdr. */
struct fw_vlan_hdr {
	__be16 h_vlan_TCI;
	__be16 h_vlan_encapsulated_proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4_key);
	__type(value, __u8);
} deny_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u32);                 /* source IPv4, network byte order */
	__type(value, struct src_stats);
} stats SEC(".maps");

static __always_inline void account(__u32 saddr, __u64 len, int dropped)
{
	struct src_stats *s, init = {};

	s = bpf_map_lookup_elem(&stats, &saddr);
	if (!s) {
		bpf_map_update_elem(&stats, &saddr, &init, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&stats, &saddr);
		if (!s)
			return;
	}
	/* Per-CPU value: no atomics needed. */
	s->packets++;
	s->bytes += len;
	if (dropped)
		s->dropped++;
}

SEC("xdp")
int xdp_fw(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct lpm_v4_key key;
	/* Length from the ctx fields: the verifier forbids subtracting packet pointers. */
	__u64 len = ctx->data_end - ctx->data;
	struct iphdr *ip;
	__u16 proto;
	void *l3;

	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	proto = eth->h_proto;
	l3 = eth + 1;

	/* Skip one VLAN tag if present. */
	if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
		struct fw_vlan_hdr *vh = l3;

		if ((void *)(vh + 1) > data_end)
			return XDP_PASS;
		proto = vh->h_vlan_encapsulated_proto;
		l3 = vh + 1;
	}
	if (proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	ip = l3;
	if ((void *)(ip + 1) > data_end)
		return XDP_PASS;

	key.prefixlen = 32;
	key.addr = ip->saddr;
	if (bpf_map_lookup_elem(&deny_v4, &key)) {
		account(ip->saddr, len, 1);
		return XDP_DROP;
	}
	account(ip->saddr, len, 0);
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
