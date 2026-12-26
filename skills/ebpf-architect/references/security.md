# Security: building safe eBPF tools and security tools with eBPF

## Privileges (least privilege)
- Kernel 5.8+: `CAP_BPF` (load programs, create maps) plus one of
  - `CAP_PERFMON`: tracing (kprobes, tracepoints, perf events, reading kernel memory)
  - `CAP_NET_ADMIN`: networking (XDP, TC, cgroup skb, sockops)
  - `CAP_SYS_ADMIN`: still needed for some program types, `bpf_probe_write_user`, iterators on
    some kernels, and loading on pre-5.8 kernels
- Systemd: `AmbientCapabilities=CAP_BPF CAP_PERFMON` and `CapabilityBoundingSet=` the same, instead of root.
- Containers: add only those capabilities, and mount `/sys/fs/bpf` and `/sys/kernel/tracing` as needed.
  Do not use `--privileged` unless required.
- BPF tokens (6.9+) let a privileged daemon delegate limited BPF rights to a container's bpffs.
- `kernel.unprivileged_bpf_disabled=1` or `2` (the default on most distros) blocks unprivileged loading.
  Keep it that way.
- Lockdown (`integrity`/`confidentiality`) blocks `bpf_probe_write_user` and, in confidentiality
  mode, reading kernel memory.

## Treat eBPF tools as sensitive software
- A loaded tracing program can read any kernel and process memory. Treat the loader binary and
  its config like root.
- **Pinned objects** in `/sys/fs/bpf` are accessible to anyone who can open the path. Set
  directory permissions, or pin in a private subdirectory.
- **Maps that control policy** (allow/deny lists) must not be writable by untrusted users. Use
  `BPF_F_RDONLY_PROG` / `BPF_F_WRONLY` flags, and freeze config maps after setup (`bpf_map_freeze`).
- **Untrusted input**: everything read from user memory (paths, argv) can change between the
  read and its use (TOCTOU) and can be truncated. Do not make security decisions on syscall
  arguments read at sys_enter. Use LSM hooks, which see the kernel's resolved objects.
- Verify the BPF objects you ship: pin checksums in your package, and use kernel-side signed BPF
  programs where your kernel supports them.

## Writing security and enforcement tools
- **Enforce with LSM BPF.** It runs at the kernel's own security check, after argument copying,
  on the actual objects (`struct file`, `struct linux_binprm`). Return `-EPERM` to deny.
  Useful hooks: `bprm_check_security` (exec), `file_open`, `inode_unlink`, `socket_connect`,
  `task_kill`, `bpf` (protect your own maps and programs), `capable`.
- **Detect with tracing**, but know its blind spots: kprobe/tracepoint reads of user arguments race
  with the process, and an attacker with root can detach your programs. Watch `bpf()` usage itself
  (LSM `bpf` hook, `tp/syscalls/sys_enter_bpf`).
- **Scope with cgroups.** Filter by `bpf_get_current_cgroup_id()` or use `lsm_cgroup` (6.0+) to apply
  policy per container.
- **Fail-safe design**: decide what happens when the daemon dies. Links detach when the loader
  exits unless pinned. Pinned programs keep enforcing with nobody watching.
- **Protect the tool**: deny `bpf()` calls that detach your links, or ptrace/kill of your daemon,
  from anyone but your own process (LSM `bpf`, `task_kill`, `ptrace_access_check`).

## Dangerous helpers to avoid in shipped code
- `bpf_probe_write_user`: writes user memory; used by rootkits; logged in dmesg.
- `bpf_override_return`: changes kernel function results; needs error-injection config.
- `bpf_send_signal`: can kill processes from a tracing context. Use it only in deliberate enforcement
  tools, and document it.

## Review checklist for an eBPF change
- Lint passes (`ebpf_lint.py --strict`) and warnings have reasons.
- License is GPL-compatible if any GPL-only helpers or kfuncs are used.
- Loader runs with the minimum capabilities; no world-writable pins.
- Policy maps are frozen or write-protected after setup.
- Behaviour on map-full, ringbuf-full and daemon exit is defined and tested.
- Kernel-version assumptions are documented and probed at runtime.
