# Debugging eBPF programs

## First questions
1. **Did it build?** Look at clang errors. Build with `-g -O2 -target bpf`. Aya: is nightly rust-src
   installed, and is bpf-linker on PATH?
2. **Did it load?** Verifier or libbpf errors. See `verifier.md` and run
   `scripts/explain_verifier_log.py`.
3. **Did it attach?** `bpftool prog show`, `bpftool link show`, `bpftool net show`, `bpftool perf show`,
   `bpftool cgroup tree`.
4. **Does it run?** `sysctl -w kernel.bpf_stats_enabled=1`, then `bpftool prog show` shows
   `run_cnt` and `run_time_ns`. If run_cnt stays 0, the hook is not firing.
5. **Is the data right?** Dump maps, print from the program, compare with a bpftrace one-liner.

## bpftool cheat sheet
```bash
bpftool prog show [id N | name X]          # loaded programs, with run stats if enabled
bpftool prog dump xlated name X [linum]    # verified instructions with source lines
bpftool prog dump jited name X             # native code
bpftool prog tracelog                      # same as cat /sys/kernel/tracing/trace_pipe
bpftool prog profile name X duration 5 cycles instructions
bpftool map show / dump name M / lookup / update / delete
bpftool link show / detach id N
bpftool net show [dev eth0]                # XDP and TC attachments
bpftool feature probe kernel               # what this kernel supports
bpftool btf dump id N                      # BTF of a loaded object
bpftool struct_ops show                    # sched_ext, tcp_congestion_ops
```

## Printing from BPF
- `bpf_printk("pid=%d len=%u", pid, len);` (at most 3 arguments), then `sudo cat /sys/kernel/tracing/trace_pipe`.
  It is slow and global, so remove it before shipping (lint DBG001).
- Aya: `info!(&ctx, "pid={}", pid)` with `EbpfLogger::init` in user space (`RUST_LOG=info`).
- For structured debugging, send a debug record through the ring buffer.

## Common runtime problems

**The probe never fires (run_cnt = 0)**
- The function is inlined or renamed on this kernel: `grep -w fn /proc/kallsyms`,
  `grep fn /sys/kernel/tracing/available_filter_functions`. Use a caller, a tracepoint, or fentry on
  a different function.
- Syscall probes: the real symbol is `__x64_sys_openat` / `__arm64_sys_openat`. Use `ksyscall/`
  or `tp/syscalls/sys_enter_openat`.
- Uprobe on the wrong binary or library path (check `ldd`, symlinks, containers' mount
  namespaces), or the symbol is stripped.
- XDP in generic mode on the wrong interface, or the traffic does not reach that interface
  (check with `tcpdump -i`).
- The program filtered itself out: check the `targ_pid` and cgroup filter settings.

**Wrong or garbage values**
- Struct layout differs between the BPF side and user space: use the same header, fixed-width
  types, and explicit padding. Check with `pahole`, or `bpftool btf dump file x.bpf.o`.
- PID confusion: `bpf_get_current_pid_tgid() >> 32` is the process ID (TGID); the lower 32
  bits are the thread ID. In containers these are host-namespace IDs (use
  `bpf_get_ns_current_pid_tgid` for namespace IDs).
- Reading a kernel field directly in a kprobe (no CO-RE) gives wrong offsets on another kernel.
- Strings not NUL-terminated: `bpf_probe_read_*_str` adds the NUL; plain `bpf_probe_read_*` does not.
- Network byte order: use `bpf_ntohs`/`bpf_htons` (`bpf_endian.h`) or `u16::from_be` in Rust.

**Lost events**
- The ring buffer is full: make it bigger, drain faster, aggregate in the kernel, sample, or filter
  earlier. Count `bpf_ringbuf_reserve` failures in a per-CPU counter and report it.
- For perf buffers, register the lost-sample callback (`perf_buffer__new` `lost_cb`).

**High overhead**
- See `performance.md`. Measure with `bpf_stats_enabled` and `bpftool prog profile`.

**It works as root but not as a service or in a container**
- Capabilities, seccomp blocking `bpf()`, bpffs or tracefs not mounted, a read-only `/sys`, or
  lockdown mode. See `security.md`.

**`Device or resource busy` attaching XDP**
Another program is attached. Check with `bpftool net show`, replace it with
`XDP_FLAGS_REPLACE`, or use libxdp for multiple programs.

## Prototype with bpftrace before writing the real tool
```bash
bpftrace -e 'kprobe:do_unlinkat { printf("%s %d\n", comm, pid); }'
bpftrace -e 'tracepoint:syscalls:sys_enter_openat { @[comm] = count(); }'
bpftrace -lv 'fentry:vfs_read'          # argument types
bpftrace -e 'kretprobe:vfs_read { @bytes = hist(retval); }'
```
When the one-liner shows the right data, the hook choice is correct. Then build the libbpf or Aya version.
