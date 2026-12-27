// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Loader for xdp_fw.bpf.c.
 * Usage: sudo ./xdp_fw -i IFACE [-d CIDR]... [-s]
 *   -d 10.0.0.0/8   add a deny prefix (repeatable)
 *   -s              generic (SKB) mode, for veth or drivers without native XDP
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "xdp_fw.h"
#include "xdp_fw.skel.h"

static volatile sig_atomic_t exiting;
static void on_signal(int sig) { (void)sig; exiting = 1; }

static int add_deny(int map_fd, const char *cidr)
{
	char buf[64], *slash;
	struct lpm_v4_key key;
	struct in_addr addr;
	unsigned char one = 1;
	long plen = 32;

	snprintf(buf, sizeof(buf), "%s", cidr);
	slash = strchr(buf, '/');
	if (slash) {
		*slash = '\0';
		plen = strtol(slash + 1, NULL, 10);
	}
	if (plen < 0 || plen > 32 || inet_pton(AF_INET, buf, &addr) != 1) {
		fprintf(stderr, "bad CIDR: %s\n", cidr);
		return -EINVAL;
	}
	key.prefixlen = (unsigned int)plen;
	key.addr = addr.s_addr;
	return bpf_map_update_elem(map_fd, &key, &one, BPF_ANY);
}

static void print_stats(int map_fd, int ncpu)
{
	struct src_stats *vals = calloc(ncpu, sizeof(*vals));
	__u32 key, next;
	int first = 1;

	if (!vals)
		return;
	printf("\n%-16s %12s %14s %10s\n", "SOURCE", "PACKETS", "BYTES", "DROPPED");
	while (bpf_map_get_next_key(map_fd, first ? NULL : &key, &next) == 0) {
		struct src_stats sum = {};
		char ip[INET_ADDRSTRLEN];

		first = 0;
		key = next;
		if (bpf_map_lookup_elem(map_fd, &key, vals))
			continue;   /* evicted between get_next_key and lookup */
		for (int i = 0; i < ncpu; i++) {
			sum.packets += vals[i].packets;
			sum.bytes += vals[i].bytes;
			sum.dropped += vals[i].dropped;
		}
		inet_ntop(AF_INET, &key, ip, sizeof(ip));
		printf("%-16s %12llu %14llu %10llu\n", ip, sum.packets, sum.bytes, sum.dropped);
	}
	free(vals);
}

int main(int argc, char **argv)
{
	const char *ifname = NULL, *deny[64];
	int ndeny = 0, opt, err = 0, ifindex, ncpu;
	__u32 flags = XDP_FLAGS_DRV_MODE;
	struct xdp_fw_bpf *skel;
	int attached = 0;

	while ((opt = getopt(argc, argv, "i:d:s")) != -1) {
		switch (opt) {
		case 'i': ifname = optarg; break;
		case 'd':
			if (ndeny < 64)
				deny[ndeny++] = optarg;
			break;
		case 's': flags = XDP_FLAGS_SKB_MODE; break;
		default: ifname = NULL; optind = argc; break;
		}
	}
	if (!ifname) {
		fprintf(stderr, "usage: %s -i IFACE [-d CIDR]... [-s]\n", argv[0]);
		return 1;
	}
	ifindex = if_nametoindex(ifname);
	if (!ifindex) {
		fprintf(stderr, "unknown interface %s\n", ifname);
		return 1;
	}
	ncpu = libbpf_num_possible_cpus();
	if (ncpu <= 0)
		return 1;

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	skel = xdp_fw_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "failed to open/load BPF object (LIBBPF_LOG_LEVEL=debug for details)\n");
		return 1;
	}
	for (int i = 0; i < ndeny; i++) {
		err = add_deny(bpf_map__fd(skel->maps.deny_v4), deny[i]);
		if (err)
			goto cleanup;
	}

	err = bpf_xdp_attach(ifindex, bpf_program__fd(skel->progs.xdp_fw), flags, NULL);
	if (err) {
		fprintf(stderr, "attach to %s failed: %s%s\n", ifname, strerror(-err),
			flags == XDP_FLAGS_DRV_MODE ? " (try -s for generic mode)" : "");
		goto cleanup;
	}
	attached = 1;
	printf("xdp_fw attached to %s; Ctrl-C to stop\n", ifname);

	while (!exiting) {
		sleep(2);
		print_stats(bpf_map__fd(skel->maps.stats), ncpu);
	}

cleanup:
	if (attached)
		bpf_xdp_detach(ifindex, flags, NULL);
	xdp_fw_bpf__destroy(skel);
	return err ? 1 : 0;
}
