// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* User-space loader for tracer.bpf.c. Usage: sudo ./tracer [-u UID] [-v] */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "tracer.h"
#include "tracer.skel.h"

static volatile sig_atomic_t exiting;
static int verbose;

static void on_signal(int sig) { (void)sig; exiting = 1; }

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static int handle_event(void *ctx, void *data, size_t len)
{
	const struct event *e = data;
	(void)ctx;
	if (len < sizeof(*e))
		return 0;
	printf("%-16s %-7d %-7d %-6u %s\n", e->comm, e->pid, e->ppid, e->uid, e->filename);
	return 0;
}

static unsigned long long total_drops(struct tracer_bpf *skel)
{
	int ncpu = libbpf_num_possible_cpus();
	unsigned long long sum = 0;
	__u32 zero = 0;
	__u64 *vals;

	if (ncpu <= 0)
		return 0;
	vals = calloc(ncpu, sizeof(*vals));
	if (!vals)
		return 0;
	if (!bpf_map__lookup_elem(skel->maps.drops, &zero, sizeof(zero), vals,
				  sizeof(*vals) * ncpu, 0))
		for (int i = 0; i < ncpu; i++)
			sum += vals[i];
	free(vals);
	return sum;
}

int main(int argc, char **argv)
{
	struct ring_buffer *rb = NULL;
	struct tracer_bpf *skel;
	long uid = -1;
	int opt, err;

	while ((opt = getopt(argc, argv, "u:v")) != -1) {
		switch (opt) {
		case 'u': uid = strtol(optarg, NULL, 10); break;
		case 'v': verbose = 1; break;
		default:
			fprintf(stderr, "usage: %s [-u UID] [-v]\n", argv[0]);
			return 1;
		}
	}

	libbpf_set_print(libbpf_print);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	skel = tracer_bpf__open();
	if (!skel) {
		fprintf(stderr, "failed to open BPF skeleton\n");
		return 1;
	}
	if (uid >= 0)
		skel->rodata->targ_uid = (unsigned int)uid;

	err = tracer_bpf__load(skel);
	if (err) {
		fprintf(stderr, "failed to load BPF object: %s (run with -v for the verifier log)\n",
			strerror(-err));
		goto cleanup;
	}
	err = tracer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "failed to attach: %s\n", strerror(-err));
		goto cleanup;
	}

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
	if (!rb) {
		err = -errno;
		fprintf(stderr, "failed to create ring buffer: %s\n", strerror(errno));
		goto cleanup;
	}

	printf("%-16s %-7s %-7s %-6s %s\n", "COMM", "PID", "PPID", "UID", "FILENAME");
	while (!exiting) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) {
			err = 0;
			break;
		}
		if (err < 0) {
			fprintf(stderr, "ring buffer poll failed: %d\n", err);
			break;
		}
		err = 0;
	}
	fprintf(stderr, "dropped events: %llu\n", total_drops(skel));

cleanup:
	ring_buffer__free(rb);
	tracer_bpf__destroy(skel);
	return err < 0 ? -err : 0;
}
