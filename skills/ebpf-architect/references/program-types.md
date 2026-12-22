# Program types and attach points

Each entry lists the section name (libbpf `SEC()`), the Aya macro, the context, valid return
values, and the minimum kernel version. "Direct reads" means the context gives typed BTF pointers
that can be dereferenced without `bpf_probe_read`.

## Tracing

### fentry / fexit (5.5+, needs BTF) — preferred kernel function hook
- C: `SEC("fentry/do_unlinkat") int BPF_PROG(name, int dfd, struct filename *name)`
- fexit also receives the return value as the last argument: `BPF_PROG(n, ..., long ret)`
- Aya: `#[fentry(function = "do_unlinkat")]` with `FEntryContext`, `#[fexit]` with `FExitContext`
- Direct reads: yes. Return: 0.
- Much cheaper than kprobes (trampoline, no int3/exception). Cannot attach to inlined or notrace
  functions. `fmod_ret/` can change the return value of functions marked for error injection.
- Sleepable variant `fentry.s/` works only on functions that may sleep.

### kprobe / kretprobe (any kernel)
- C: `SEC("kprobe/do_unlinkat") int BPF_KPROBE(name, int dfd, struct filename *name)`;
  `SEC("kretprobe/...") int BPF_KRETPROBE(name, long ret)`
- Syscalls: `SEC("ksyscall/openat") int BPF_KSYSCALL(name, int dfd, const char *path)`
  (libbpf 1.0+) handles the arch-specific `__x64_sys_` prefix and pt_regs wrapping.
- Multi-attach: `SEC("kprobe.multi/tcp_*")` (5.18+) attaches to many functions with one link.
- Aya: `#[kprobe]`, `#[kretprobe]` with `ProbeContext` / `RetProbeContext`, `ctx.arg::<T>(n)`, `ctx.ret()`
- Direct reads: no. Use `BPF_CORE_READ` / `bpf_probe_read_kernel`. Return: 0.
- Internal functions change between versions and may be inlined; check `/proc/kallsyms` and
  `/sys/kernel/tracing/available_filter_functions`.

### tracepoint (any kernel) — stable ABI
- C: `SEC("tp/syscalls/sys_enter_openat") int name(struct trace_event_raw_sys_enter *ctx)`
  The format is in `/sys/kernel/tracing/events/<cat>/<name>/format`. vmlinux.h has
  `trace_event_raw_<name>` structs.
- Aya: `#[tracepoint]` with `TracePointContext`, `ctx.read_at::<T>(offset)` (offsets from the format file)
- Direct reads: context fields yes, pointers inside no. Return: 0.

### tp_btf / raw_tp (4.17+ raw, 5.5+ tp_btf)
- C: `SEC("tp_btf/sched_process_exec") int BPF_PROG(name, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)`
- Arguments are the raw tracepoint arguments (see `TP_PROTO` in the kernel source), not the
  formatted fields. tp_btf gives direct reads; raw_tp does not.
- Aya: `#[btf_tracepoint(function = "sched_process_exec")]`, `#[raw_tracepoint]`
- Cheaper than classic tracepoints (no field formatting).

### uprobe / uretprobe / USDT (user space)
- C: `SEC("uprobe//usr/lib/libc.so.6:malloc") int BPF_UPROBE(name, size_t size)`, or
  `SEC("uprobe")` and attach by hand with `bpf_program__attach_uprobe_opts`
- USDT: `SEC("usdt/./app:provider:probe") int BPF_USDT(name, int arg1)` (libbpf 0.8+, needs `usdt.bpf.h`)
- Aya: `#[uprobe]` / `#[uretprobe]`, attached with `program.attach("func", "/path/bin", pid, None)`
- Read user memory with `bpf_probe_read_user` / `bpf_probe_read_user_str`. `uprobe.s/` is sleepable
  and may use `bpf_copy_from_user`.

### perf_event (any kernel): sampling profilers
- C: `SEC("perf_event") int name(struct bpf_perf_event_data *ctx)`, then
  `bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK)` or `bpf_get_stack`
- Aya: `#[perf_event]` with `PerfEventContext`
- Attach per CPU with `perf_event_open` (PERF_COUNT_SW_CPU_CLOCK at e.g. 99 Hz).

### iter (5.8+): dump kernel objects
- `SEC("iter/task") int name(struct bpf_iter__task *ctx)`, writing with `BPF_SEQ_PRINTF`. Read by
  `cat`-ing a pinned iterator or with `bpf_iter_create`.

## Networking

### XDP (4.8+, native driver support varies)
- C: `SEC("xdp") int name(struct xdp_md *ctx)`; `SEC("xdp.frags")` for multi-buffer (5.18+)
- Aya: `#[xdp]` with `XdpContext`
- Return: `XDP_PASS`, `XDP_DROP`, `XDP_TX` (bounce out the same NIC), `XDP_REDIRECT` (with
  `bpf_redirect_map` into DEVMAP/CPUMAP/XSKMAP), `XDP_ABORTED` (drop and trace).
- Runs before skb allocation: fastest path, ingress only. Modes: native (driver), offload,
  generic/SKB (slow fallback for testing). Use `XDP_FLAGS_SKB_MODE` in VMs without driver support.
- Attach: `bpf_program__attach_xdp(prog, ifindex)` (bpf_link, 5.9+) or `ip link set dev eth0 xdp obj x.o sec xdp`.

### TC / tcx (4.1+ cls_bpf; tcx 6.6+)
- C: `SEC("tc")` (classic cls_bpf, via `bpf_tc_hook_create`/`bpf_tc_attach`), or
  `SEC("tcx/ingress")`, `SEC("tcx/egress")` (6.6+, link based and multi-program, preferred on new kernels)
- Context: `struct __sk_buff *skb` — `skb->data`, `skb->data_end`, `skb->mark`, `skb->ifindex`, ...
- Return: `TC_ACT_OK` (0), `TC_ACT_SHOT` (2, drop), `TC_ACT_REDIRECT` (7, with `bpf_redirect`),
  `TC_ACT_UNSPEC` (-1, next program), `TCX_NEXT`/`TCX_PASS`/`TCX_DROP`/`TCX_REDIRECT` for tcx.
- Aya: `#[classifier]` with `TcContext`, attached with `SchedClassifier::attach(iface, TcAttachType::Ingress)`.
- Works on ingress and egress, on any device (veth, tunnels), has skb metadata. Use
  `bpf_skb_load_bytes` for non-linear data, or `bpf_skb_pull_data` first.

### cgroup hooks (4.10+)
- `cgroup_skb/ingress|egress`: return 1 (allow) or 0 (drop), per cgroup
- `cgroup/connect4|6`, `cgroup/sendmsg4|6`, `cgroup/bind4|6`: rewrite or deny socket addresses
  (transparent proxies, service load balancing)
- `cgroup/sock_create`, `cgroup/sysctl`, `cgroup/dev`, `cgroup/getsockopt|setsockopt`
- Attach to a cgroup v2 fd: `bpf_program__attach_cgroup(prog, cgroup_fd)`.

### socket level
- `sockops` (4.13+): TCP events (connect, established, RTT, retransmit) with `struct bpf_sock_ops`,
  used for TCP tuning and to add sockets to a SOCKMAP
- `sk_msg` / `sk_skb/stream_verdict` (4.17+): socket redirect between local sockets (sockmap acceleration)
- `socket` (3.19+): classic socket filter attached with SO_ATTACH_BPF, can only truncate or drop
- `sk_lookup` (5.9+): choose which socket receives an incoming connection
- `flow_dissector` (4.20+), `netfilter` (6.4+: netfilter hooks with `struct bpf_nf_ctx`)

## Security

### LSM BPF (5.7+, needs `CONFIG_BPF_LSM=y` and `bpf` in the `lsm=` boot list)
- C: `SEC("lsm/file_open") int BPF_PROG(name, struct file *file)` returns `0` (allow) or
  `-EPERM` (deny). `SEC("lsm.s/...")` is sleepable (it can use `bpf_ima_file_hash` and `bpf_d_path`).
- `lsm_cgroup/` (6.0+) scopes the hook to a cgroup.
- Aya: `#[lsm(hook = "file_open")]` with `LsmContext`
- Hook list: `security_*` functions in include/linux/lsm_hook_defs.h. The previous return value is
  the last argument in BPF_PROG (`int ret`); if ret != 0, return it unchanged.

### seccomp
Seccomp uses classic BPF (cBPF), not eBPF. Use libseccomp for syscall filtering, and LSM BPF or
tracing for richer policy.

## Scheduling: sched_ext (6.12+, `CONFIG_SCHED_CLASS_EXT=y`)
- `SEC(".struct_ops.link") struct sched_ext_ops my_ops = { .select_cpu = ..., .enqueue = ..., .dispatch = ..., .name = "my_sched" };`
- Callbacks use `BPF_STRUCT_OPS(name, ...)` and kfuncs such as `scx_bpf_dsq_insert`
  (called `scx_bpf_dispatch` before 6.13), `scx_bpf_create_dsq`, `scx_bpf_consume` / `scx_bpf_dsq_move_to_local`.
- Start from the scx repo (github.com/sched-ext/scx): its `scx_simple` example and the
  `scx/common.bpf.h` header. The Rust framework there is `scx_utils` / `scx_rustland_core`.
- If the scheduler misbehaves, the kernel's watchdog ejects it and falls back to CFS/EEVDF. Safe to experiment.

## Other struct_ops
- `tcp_congestion_ops` (5.6+): TCP congestion control written in BPF
- `hid_bpf_ops` (6.11+): HID device fixups

## Picking between similar hooks
- Need the **return value** of a kernel function: fexit (has args and ret) > kretprobe (ret only).
- Need **stable** across kernel upgrades: tracepoint > tp_btf > fentry > kprobe.
- Need to **block** something: LSM > cgroup hooks (network/device) > XDP/TC (packets). Never a
  tracing program.
- Need **per-process/container** scope: filter on `bpf_get_current_cgroup_id()` or use cgroup
  hooks; do not filter by PID in user space after the fact.
- Need **sys_enter for all syscalls**: `tp/raw_syscalls/sys_enter` (one hook, filter on id), not
  one probe per syscall.
