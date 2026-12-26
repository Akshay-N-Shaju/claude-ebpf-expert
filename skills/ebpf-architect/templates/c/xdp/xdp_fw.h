/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef __XDP_FW_H
#define __XDP_FW_H

struct lpm_v4_key {
	unsigned int prefixlen;   /* bits that must match */
	unsigned int addr;        /* network byte order */
};

struct src_stats {
	unsigned long long packets;
	unsigned long long bytes;
	unsigned long long dropped;
};

#endif /* __XDP_FW_H */
