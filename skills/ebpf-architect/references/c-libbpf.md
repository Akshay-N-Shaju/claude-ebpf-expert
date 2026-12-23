# C with libbpf, CO-RE and skeletons

The reference stack. The kernel side is `*.bpf.c`, compiled by clang to a BPF object. `bpftool`
generates a skeleton header from the object, and the user-space loader includes it to open, load,
attach and read maps with typed accessors. Starter project: `templates/c/`.

## Project layout

```
myprog/
  Makefile
  vmlinux.h                 # generated: scripts/gen_vmlinux.sh (or vendored per arch)
  myprog.h                  # types shared by both sides (event structs, constants)
  myprog.bpf.c              # kernel side
  myprog.c                  # user-space loader
  libbpf/ (submodule, optional)   bpftool/ (submodule, optional)
```

Vendoring libbpf and bpftool as submodules (the libbpf-bootstrap approach) fixes their versions
and lets you link libbpf statically, so the binary runs anywhere. Otherwise use distro `libbpf-dev`
(1.0+) and `bpftool`.

## Kernel side skeleton

```c
// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>      /* SEC, __uint, __type, bpf_printk, helpers */
#include <bpf/bpf_tracing.h>      /* BPF_PROG, BPF_KPROBE, PT_REGS_* */
#include <bpf/bpf_core_read.h>    /* BPF_CORE_READ, bpf_core_field_exists */
#include "myprog.h"

const volatile pid_t targ_pid = 0;   /* set from user space before load */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("fentry/do_unlinkat")
int BPF_PROG(on_unlink, int dfd, struct filename *name)
{
	pid_t pid = bpf_get_current_pid_tgid() >> 32;
	struct event *e;

	if (targ_pid && pid != targ_pid)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid = pid;
	bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), BPF_CORE_READ(name, name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
```

Useful macros:
- `BPF_PROG(name, args...)` for fentry/fexit/tp_btf/lsm/struct_ops: typed arguments
- `BPF_KPROBE` / `BPF_KRETPROBE` / `BPF_KSYSCALL` / `BPF_UPROBE` / `BPF_USDT`: arguments unpacked from pt_regs
- `BPF_CORE_READ(src, a, b, c)`: safe, relocatable `src->a->b->c`; `BPF_CORE_READ_INTO(&dst, ...)`;
  `BPF_CORE_READ_STR_INTO`
- `bpf_core_field_exists`, `bpf_core_type_exists`, `bpf_core_enum_value`, `bpf_core_field_size`
- `__always_inline` on small helpers, `static __noinline` for real subprograms (bpf-to-bpf
  calls lower verifier cost for code that repeats)
- `barrier_var(x)` stops clang from reordering a bounds check away

## Shared header

```c
/* myprog.h: include from both sides; no kernel headers here */
#ifndef __MYPROG_H
#define __MYPROG_H
#define FILENAME_LEN 256
struct event {
	int pid;
	char filename[FILENAME_LEN];
};
#endif
```
In the `.bpf.c` file, include `vmlinux.h` first so the fixed-width types exist. In user space,
include `<linux/types.h>` or `<stdint.h>` first.

## User-space loader

```c
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <bpf/libbpf.h>
#include "myprog.h"
#include "myprog.skel.h"

static volatile sig_atomic_t exiting;
static void sig(int s) { exiting = 1; }

static int on_event(void *ctx, void *data, size_t len)
{
	const struct event *e = data;
	printf("%-7d %s\n", e->pid, e->filename);
	return 0;
}

int main(int argc, char **argv)
{
	struct myprog_bpf *skel;
	struct ring_buffer *rb = NULL;
	int err;

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);   /* no-op on libbpf 1.0+, harmless */
	signal(SIGINT, sig); signal(SIGTERM, sig);

	skel = myprog_bpf__open();
	if (!skel) { fprintf(stderr, "open failed\n"); return 1; }
	skel->rodata->targ_pid = argc > 1 ? atoi(argv[1]) : 0;   /* before load */

	err = myprog_bpf__load(skel);          /* the verifier runs here */
	if (err) { fprintf(stderr, "load failed: %d\n", err); goto out; }
	err = myprog_bpf__attach(skel);        /* auto-attach using SEC() names */
	if (err) { fprintf(stderr, "attach failed: %d\n", err); goto out; }

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	if (!rb) { err = -1; goto out; }
	while (!exiting) {
		err = ring_buffer__poll(rb, 100 /* ms */);
		if (err == -EINTR) { err = 0; break; }
		if (err < 0) break;
	}
out:
	ring_buffer__free(rb);
	myprog_bpf__destroy(skel);             /* detaches and frees everything */
	return err < 0 ? -err : 0;
}
```

Key APIs:
- Skeleton: `__open`, `__open_and_load`, `__load`, `__attach`, `__destroy`;
  `skel->rodata`/`bss`/`data` for globals; `skel->maps.X`, `skel->progs.X`, `skel->links.X`
- Manual attach: `bpf_program__attach_kprobe`, `_uprobe_opts`, `_tracepoint`, `_xdp`, `_tcx`,
  `_cgroup`, `_usdt`, `_kprobe_multi_opts`; TC classic: `bpf_tc_hook_create` + `bpf_tc_attach`
- Maps: `bpf_map__lookup_elem(map, &k, sizeof(k), &v, sizeof(v), 0)`, `bpf_map_get_next_key(fd, ...)`,
  `bpf_map__set_max_entries` (before load), `bpf_map__pin`
- Logs: `libbpf_set_print(fn)` to capture libbpf and verifier output;
  `bpf_object_open_opts.kernel_log_level = 1 | 2 | 4` for verbose verifier logs
- Custom BTF: `bpf_object_open_opts.btf_custom_path`

## Makefile essentials

```make
ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/;s/ppc64le/powerpc/;s/riscv64/riscv/;s/s390x/s390/')
CLANG ?= clang
BPFTOOL ?= bpftool
CFLAGS := -g -O2 -Wall
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

%.bpf.o: %.bpf.c vmlinux.h %.h
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	llvm-strip -g $@ 2>/dev/null || true   # optional: strip DWARF, keep BTF

%.skel.h: %.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

myprog: myprog.c myprog.skel.h
	$(CC) $(CFLAGS) $< -lbpf -lelf -lz -o $@
```
- `-g` is required: it emits BTF and CO-RE relocations.
- `-O2` is required: unoptimized BPF code almost never passes the verifier.
- `-D__TARGET_ARCH_x86` (etc.) is required for `PT_REGS_*` / `BPF_KPROBE`.
- Set `-mcpu=v3` for newer instructions (kernel 5.1+: 32-bit jumps and ALU), which usually gives
  smaller code and fewer verifier issues. Recent LLVM releases default to v3; set it explicitly
  anyway so builds do not change with the compiler version.
- Static binary: link `libbpf.a` with `-lelf -lz` (and `-lzstd` for newer libelf).

## Porting from BCC
- Replace `BPF_HASH(...)` macros with BTF map definitions, and `bpf_trace_printk` output with a ring buffer.
- Replace direct kernel struct access (which BCC rewrites for you) with `BPF_CORE_READ`.
- Replace Python string templating of settings with `const volatile` globals.
- libbpf-tools in the BCC repo (libbpf-tools/*.bpf.c) show ported versions of most BCC tools.
