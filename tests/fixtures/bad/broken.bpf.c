#include "vmlinux.h"
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

struct bpf_map_def SEC("maps") old_map = {
	.type = BPF_MAP_TYPE_HASH,
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1000);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
} nosize SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__type(key, int);
	__type(value, __u64);
} tstore SEC(".maps");

SEC("kprobe/do_sys_openat2")
int probe(struct pt_regs *ctx)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	char big[1024];
	__u64 *v;
	int n = ctx->di, i;
	float ratio = 0.5;
	char *buf = malloc(64);

	v = bpf_map_lookup_elem(&nosize, &n);
	*v += 1;
	for (i = 0; i < n; i++)
		big[i] = 0;
	while (1) {
		n--;
	}
	if (strlen(big) > 3)
		bpf_printk("pid %d", task->real_parent->tgid);
	bpf_ringbuf_reserve(&rb, 64, 0);
	return 0;
}

SEC("xdp")
int bad_xdp(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	struct ethhdr *eth = data;
	return eth->h_proto ? XDP_DROP : XDP_PASS;
}

SEC("foo/bar")
int unknown(void *ctx) { return 0; }

char LICENSE[] SEC("license") = "Proprietary";
