/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Types shared by tracer.bpf.c and tracer.c. No kernel headers here. */
#ifndef __TRACER_H
#define __TRACER_H

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 127

struct event {
	int pid;
	int ppid;
	unsigned int uid;
	unsigned long long ts_ns;
	char comm[TASK_COMM_LEN];
	char filename[MAX_FILENAME_LEN + 1];
};

#endif /* __TRACER_H */
