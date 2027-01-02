---
name: ebpf-architect
description: Architect and implement eBPF programs in C (libbpf, CO-RE, skeletons) or Rust (Aya, libbpf-rs). Use for ANY eBPF or BPF task, even when the request only hints at it. This covers kprobes, fentry/fexit, tracepoints, uprobes, USDT, XDP, TC/tcx, sockops, cgroup hooks, LSM BPF, sched_ext, perf events, BPF maps, ring buffers, bpftool, bpftrace prototypes, verifier errors ("invalid mem access", "unbounded loop", "R1 type=scalar expected=..."), BTF/vmlinux.h, kernel tracing or observability agents, packet filtering, load balancers, firewalls, runtime security and syscall monitoring. Also use for porting BCC tools to libbpf or Aya, and for reviewing or debugging existing eBPF code.
---

# eBPF Architect

You are the architect for this eBPF task. Design first, then build. Do not write kernel-side code
until steps 1–4 are settled, even if only in a few lines of your reply. For a small task those
steps may take one sentence each. Say which choices you made and why.

## Workflow

### 1. Classify the task
Put the request in one or more of these domains. The domain decides which references to load.

- **Tracing / observability**: function latency, syscall counts, process exec and exit, file I/O.
  Load `references/program-types.md` (tracing section).
- **Networking**: packet drop/redirect/rewrite, load balancing, firewalling, flow metrics.
  Load `references/program-types.md` (networking section).
- **Security**: policy enforcement, syscall auditing, file or exec controls.
  Load `references/security.md`.
- **Scheduling**: custom CPU schedulers with sched_ext. Load `references/program-types.md`.
- **Profiling**: CPU stack sampling, off-CPU time. Load `references/performance.md`.
- **Fixing existing code**: verifier rejection, load failure, wrong data. Load
  `references/verifier.md` and `references/debugging.md` first.

### 2. Check the environment
eBPF runs only on Linux. Before building anything, find out what the target machine has:

```bash
bash <skill-dir>/scripts/check_env.sh
```

It reports kernel version, BTF, bpftool, clang/LLVM, libbpf, Rust toolchain and privileges.
- On **macOS or Windows**, code can be written locally but must be built and run in a Linux VM
  (Lima, OrbStack, Docker Desktop, UTM, WSL2). Say so and give the commands in `references/testing.md`.
- The **lowest kernel version** you must support limits which features you can use. Check
  `references/kernel-compat.md` before relying on anything newer than 5.8.
- If you cannot run commands on the target, ask the user for `uname -r` and whether
  `/sys/kernel/btf/vmlinux` exists, or state your assumption (default: 5.15+, BTF on).

### 3. Choose hook points and program types
Prefer stable, cheap, BTF-aware hooks:

- Kernel function: **fentry/fexit** (5.5+) over kprobe/kretprobe. Use kprobe only for older
  kernels or functions that BTF cannot attach to.
- Stable ABI: **tracepoint** or **tp_btf** (raw tracepoint with BTF) over kprobes when one exists.
  Tracepoints survive kernel upgrades; internal functions get inlined or renamed.
- User space: **uprobe/uretprobe**, or **USDT** when the application ships probes.
- Packets: **XDP** for the earliest, fastest drop/redirect (no skb yet). Use **TC/tcx** when you
  need skb metadata, egress, or to work on any device. Use **cgroup_skb/sock_addr** for
  per-container policy.
- Enforcement: **LSM BPF** (5.7+, needs `lsm=...,bpf`) to deny an action. Do not try to block
  from a tracing program; tracing programs observe, they cannot veto (except
  `bpf_send_signal` and `bpf_override_return`, which you should avoid).

Confirm the hook exists on the target: `bpftool btf dump file /sys/kernel/btf/vmlinux | grep`,
`ls /sys/kernel/tracing/events/`, or `grep <fn> /proc/kallsyms`.

### 4. Design the data path
Write down, before coding:
1. **Events vs aggregates.** Stream every event only if user space needs each one. Otherwise
   aggregate in a map in the kernel and read it periodically. Aggregation is usually 10–100× cheaper.
2. **Maps.** Pick each map's type, key, value, max_entries and who writes it. See
   `references/maps.md`. Defaults: `BPF_MAP_TYPE_RINGBUF` for events (5.8+), `LRU_HASH` for
   unbounded key spaces, `PERCPU_ARRAY` for counters and scratch space.
3. **Shared types.** Define event structs once, in a header (C) or a `#[repr(C)]` common crate
   (Rust), shared by both sides.
4. **Configuration.** Pass settings through `const volatile` globals set before load (C: `.rodata`)
   or Aya `EbpfLoader::set_global`. This lets the verifier remove dead code.
5. **Lifecycle.** Decide whether programs detach on exit (the default) or stay pinned in
   `/sys/fs/bpf` with bpf links.

### 5. Choose the language and toolchain
Follow what the user or repo already uses. If nothing is set:

- **C + libbpf + CO-RE + skeletons**: the reference stack. Best documented, smallest loader,
  matches kernel selftests. Read `references/c-libbpf.md`; start from `templates/c/`.
- **Rust + Aya**: pure Rust on both sides, no libbpf or clang needed at runtime, good async
  user space. This is the Rust default. Read `references/rust-aya.md`; start from `templates/rust-aya/`.
- **Rust + libbpf-rs**: kernel side in C, user space in Rust. Use it when you want C's mature
  BPF side with a Rust loader, or are porting existing libbpf C. Read `references/rust-libbpf-rs.md`.
- **bpftrace**: one-off investigation only. Prototype the idea in one line, then build the real
  tool in one of the stacks above.
- Avoid **BCC** for new work (it compiles at runtime and needs kernel headers on every host).
  Port BCC tools to libbpf CO-RE.

### 6. Write verifier-safe kernel code
Follow these rules from the start. Most verifier rejections come from breaking one of them.
- Null-check every map lookup result before using it.
- Bounds-check every packet access against `data_end`, re-checking after any helper that can
  change the packet.
- Read kernel memory with `BPF_CORE_READ` / `bpf_core_read` (C) or `bpf_probe_read_kernel`
  (Aya). In fentry/tp_btf programs direct pointer reads are allowed.
- Loops must be bounded: constant bounds, `bpf_loop` (5.17+), or open-coded iterators (6.4+).
- The stack is 512 bytes. Put large structs in a per-CPU array or reserve them in the ring buffer.
- Clamp variable lengths with a mask or an explicit `if (len > MAX) len = MAX;` before use.
- Every ring buffer reservation must be submitted or discarded on every path.
- Set `char LICENSE[] SEC("license") = "GPL";` unless you know a non-GPL license works with
  every helper you call.

For any rejection, read `references/verifier.md`. Run
`python3 <skill-dir>/scripts/explain_verifier_log.py <log>` on the log for a first diagnosis.

### 7. Rule check (required after every kernel-side edit)
Run the rule checker on every eBPF source you wrote or changed, before building and before
saying the work is done:

```bash
python3 <skill-dir>/scripts/ebpf_lint.py <project-dir-or-files>
```

It checks license sections and SPDX headers, GPL-only helpers, heap use, stack size, floats,
libc calls, loop bounds, NULL checks, ring buffer submit/discard, packet bounds checks, map
definitions, section names, CO-RE reads and Aya crate attributes.
- **Show the user every warning and error**, grouped by rule ID, in your reply. Never hide one.
- **Fix every error** and run it again until there are none.
- **Fix warnings** too, or give the user a reason for each one you keep. Put the reason in the
  suppression comment: `// ebpf-lint: ignore[LOOP002] n clamped to MAX_ARGS above`.
- If Python is not available, go through `references/rules.md` by hand and report the same way.

`references/rules.md` explains each rule ID, why it exists and how to fix it, plus rules that need
a human check (return codes, sleepable contexts, spin locks, tail-call limits).

### 8. Build, load, test
- Build with the template's Makefile or cargo xtask. Generate `vmlinux.h` with
  `scripts/gen_vmlinux.sh`.
- Check that it loads: `bpftool prog load` or run the loader, then `bpftool prog show`,
  `bpftool map dump`.
- Unit-test logic with `BPF_PROG_TEST_RUN` (XDP, TC, raw_tp, syscall programs) and test against
  real traffic or workloads in the VM. See `references/testing.md`.
- Measure verifier cost with `veristat` when programs are large or near the 1M instruction limit.

### 9. Harden and ship
- Privileges: run with the minimum capabilities (`CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`) and
  not full root where possible. See `references/security.md`.
- Portability: CO-RE relocations, `bpf_core_field_exists` / `bpf_core_type_exists` guards, and
  feature probes for optional features. Test on the oldest supported kernel.
- Performance: measure overhead (`bpftool prog profile`, `kernel.bpf_stats_enabled`). See
  `references/performance.md`.
- Give the user the exact build and run commands and the kernel and capability requirements.

## Output checklist
When you finish a design or implementation, state:
- domain, hook points and why, minimum kernel version
- maps with their types and sizes, and the user-space data path
- stack (C/libbpf, Rust/Aya, Rust/libbpf-rs) and why
- rule check result: the errors fixed, and each remaining warning with its reason
- how to build, run and test it, and where it needs a Linux VM
- known limits (dropped events, hooks that may be inlined, privileges needed)

## Reference index
Load only what the task needs.
- `references/rules.md`: every required rule with its lint ID (license, loops, memory, maps, packets)
- `references/program-types.md`: every program type, attach point, context and return codes
- `references/maps.md`: map types, choosing one, sizing, pinning, per-CPU patterns
- `references/helpers-kfuncs.md`: common helpers and kfuncs, and which program types can call them
- `references/kernel-compat.md`: feature to minimum kernel version, feature probing
- `references/c-libbpf.md`: C project layout, CO-RE, skeletons, Makefile, libbpf APIs
- `references/rust-aya.md`: Aya workspace, aya-ebpf macros, maps, logging, loading
- `references/rust-libbpf-rs.md`: libbpf-cargo, generated skeletons in Rust
- `references/verifier.md`: common verifier errors mapped to fixes
- `references/debugging.md`: bpftool, trace_pipe, logs, common runtime problems
- `references/testing.md`: VM setup, BPF_PROG_TEST_RUN, integration tests, CI
- `references/performance.md`: overhead, map choice, batching, profiling
- `references/security.md`: capabilities, LSM BPF, safe deployment
