# Kernel compatibility

Pick the **oldest kernel you must support** first. Everything else follows from it. Distro
kernels often backport BPF features (RHEL 8.x has much of 5.x BPF on a "4.18" kernel), so probe
features at runtime instead of trusting `uname -r`.

## Common distro baselines
- Ubuntu 20.04: 5.4 (HWE 5.15) · 22.04: 5.15 (HWE 6.8) · 24.04: 6.8
- Debian 11: 5.10 · 12: 6.1 · 13: 6.12
- RHEL/Rocky 8: 4.18 with backports · 9: 5.14 with backports · 10: 6.12
- Amazon Linux 2: 5.10 · 2023: 6.1+
- GKE / EKS / AKS node images: usually 5.15–6.x, with BTF

## Feature → minimum upstream kernel
- 4.1: kprobes, TC cls_bpf
- 4.7: tracepoints · 4.8: XDP · 4.9: perf_event programs
- 4.10: cgroup skb/sock · 4.14: bpf-to-bpf function calls are 4.16, sockmap 4.14
- 4.17: raw tracepoints · 4.18: BTF in the kernel (types only), bpf_fib_lookup
- 4.20: queue/stack maps, flow_dissector
- 5.1: bpf_spin_lock · 5.2: global data (.data/.bss/.rodata), 1M-instruction verifier limit
  (it was 4096 instructions for unprivileged, 128k states before)
- 5.3: bounded loops, CAP limits relaxed
- 5.4: `/sys/kernel/btf/vmlinux` (CONFIG_DEBUG_INFO_BTF), which CO-RE needs
- 5.5: fentry/fexit, `bpf_probe_read_kernel`/`_user`, BTF-typed tracing
- 5.6: struct_ops (TCP congestion control), batch map ops
- 5.7: LSM BPF, bpf_link for cgroup
- 5.8: **ring buffer**, `CAP_BPF` / `CAP_PERFMON`, BPF iterators, XDP bpf_link 5.9
- 5.9: sk_lookup · 5.10: sleepable programs, `bpf_d_path`, inode storage
- 5.11: task storage, memcg-based accounting (no more RLIMIT_MEMLOCK), `bpf_get_current_task_btf`
- 5.13: kfunc calls from BPF, `bpf_snprintf`, `bpf_for_each_map_elem`
- 5.15: `bpf_get_attach_cookie`, `bpf_get_func_ip`
- 5.16: bloom filter · 5.17: **`bpf_loop`**, `bpf_strncmp`, `bpf_get_func_arg`
- 5.18: kprobe.multi, XDP multi-buffer (xdp.frags)
- 6.1: user ringbuf, dynptrs begin · 6.2: `bpf_obj_new`, linked lists, task kfuncs, cgroup storage
- 6.3: rbtree, cpumask kfuncs · 6.4: **open-coded iterators (`bpf_for`)**, refcounted objects,
  netfilter programs, skb/xdp dynptrs
- 6.6: **tcx** (link-based TC), uprobe.multi · 6.7: netkit, BPF token starts
- 6.8: `bpf_get_file_xattr`
- 6.9: BPF arena · 6.10: crypto kfuncs · 6.11: HID-BPF struct_ops
- 6.12: **sched_ext**, `bpf_path_d_path` · 6.13: sched_ext kfunc renames
  (`scx_bpf_dispatch` became `scx_bpf_dsq_insert`)

Dates move; when it matters, confirm in the kernel git history or
github.com/iovisor/bcc/blob/master/docs/kernel-versions.md.

## Supporting several kernels from one binary (CO-RE)

1. Compile once against `vmlinux.h`, with `-g` so the object carries BTF and relocations.
2. Guard optional fields and types:
   ```c
   if (bpf_core_field_exists(task->loginuid))
       uid = BPF_CORE_READ(task, loginuid.val);
   ```
3. Renamed fields: define "flavors" with a triple-underscore suffix and use whichever exists:
   ```c
   struct task_struct___old { long state; } __attribute__((preserve_access_index));
   if (bpf_core_field_exists(((struct task_struct___old *)t)->state))
       s = BPF_CORE_READ((struct task_struct___old *)t, state);
   else
       s = BPF_CORE_READ(t, __state);
   ```
4. Kernel config values: `extern int LINUX_KERNEL_VERSION __kconfig;` and
   `extern bool CONFIG_X __kconfig __weak;`.
5. Optional programs: mark them `SEC("?fentry/...")` (autoload off) and have user space enable
   them with `bpf_program__set_autoload(prog, true)` after probing.
6. Probe from user space: `libbpf_probe_bpf_prog_type`, `libbpf_probe_bpf_map_type`,
   `libbpf_probe_bpf_helper`. In Aya: `aya::sys::is_program_supported`, or try loading and fall back.
7. Kernels without BTF: ship BTF files from BTFHub (or generate minimal ones with
   `bpftool gen min_core_btf`) and pass them via `btf_custom_path`.

## Ring buffer fallback for pre-5.8 kernels
Declare both maps, probe `BPF_MAP_TYPE_RINGBUF`, disable the unused program variant with
`bpf_program__set_autoload`, and set the unused map's max_entries to 0 or 1 before load.
The libbpf-tools `compat.h` / `compat.bpf.h` pattern does exactly this.
