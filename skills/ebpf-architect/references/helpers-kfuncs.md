# Helpers and kfuncs

Helpers are the fixed, stable BPF API (`bpf_*` functions with numeric IDs). Kfuncs are kernel
functions exported to BPF through BTF. They are newer and more powerful but carry no stability
promise. Full list: `man 7 bpf-helpers`, `bpftool feature probe`, and
docs.kernel.org/bpf/kfuncs.html. Always check that a helper works for your program type
(`bpftool feature probe kernel | grep <prog_type>`).

## Core helpers (every program type)

- `bpf_map_lookup_elem`, `bpf_map_update_elem`, `bpf_map_delete_elem`
- `bpf_ktime_get_ns` (monotonic), `bpf_ktime_get_boot_ns` (5.8+, counts suspend),
  `bpf_ktime_get_tai_ns` (6.1+)
- `bpf_get_smp_processor_id`, `bpf_get_prandom_u32`
- `bpf_tail_call`, `bpf_loop` (5.17+), `bpf_for_each_map_elem` (5.13+)
- `bpf_ringbuf_reserve` / `submit` / `discard` / `output` / `query` (5.8+)
- `bpf_spin_lock` / `bpf_spin_unlock` (5.1+; not every program type may use them, check with bpftool feature probe)
- `bpf_strncmp` (5.17+), `bpf_snprintf` (5.13+)
- `bpf_trace_printk` / `bpf_printk` (GPL-only, debugging only; output goes to `/sys/kernel/tracing/trace_pipe`)

## Tracing helpers (kprobe, tracepoint, fentry, perf_event, uprobe, LSM)

- `bpf_get_current_pid_tgid()`: `>> 32` gives the TGID (the user-space "PID"), `& 0xffffffff`
  the TID
- `bpf_get_current_uid_gid()`, `bpf_get_current_comm(buf, 16)`, `bpf_get_current_cgroup_id()`
- `bpf_get_current_task()` / `bpf_get_current_task_btf()` (5.11+, a typed pointer usable for direct reads)
- `bpf_probe_read_kernel[_str]` / `bpf_probe_read_user[_str]` (5.5+; the old `bpf_probe_read` is
  ambiguous across address spaces and does not work on every architecture)
- `bpf_copy_from_user` (sleepable programs only, 5.10+)
- `bpf_get_stackid`, `bpf_get_stack` (kernel and user stacks, `BPF_F_USER_STACK`)
- `bpf_perf_event_output` (older event streaming), `bpf_send_signal` (5.3+)
- `bpf_get_func_ip` (5.15+), `bpf_get_func_arg` / `bpf_get_func_ret` (5.17+, fentry/fexit)
- `bpf_get_attach_cookie` (5.15+): a per-attachment user value, so one program can serve many attach points
- `bpf_d_path` (5.10+, allowlisted hooks only): the full path of a `struct path`

## Networking helpers

- XDP: `bpf_xdp_adjust_head`, `bpf_xdp_adjust_tail`, `bpf_xdp_adjust_meta`,
  `bpf_redirect_map`, `bpf_xdp_load_bytes` / `store_bytes` (5.18+, for frags), `bpf_fib_lookup`
- TC: `bpf_skb_load_bytes`, `bpf_skb_store_bytes`, `bpf_l3_csum_replace`, `bpf_l4_csum_replace`,
  `bpf_csum_diff`, `bpf_redirect`, `bpf_redirect_peer` (5.10+), `bpf_redirect_neigh` (5.10+),
  `bpf_skb_change_head|tail|proto`, `bpf_skb_adjust_room`, `bpf_skb_vlan_push|pop`,
  `bpf_skb_pull_data`, `bpf_set_hash`, `bpf_skb_get_tunnel_key|set_tunnel_key`
- Sockets: `bpf_sk_lookup_tcp|udp` (must `bpf_sk_release`), `bpf_skc_lookup_tcp`,
  `bpf_sk_assign`, `bpf_sock_map_update`, `bpf_msg_redirect_map`, `bpf_sk_redirect_map`,
  `bpf_setsockopt|getsockopt` (sockops, some cgroup hooks)
- Both: `bpf_fib_lookup` (routing table lookup for fast forwarding), `bpf_check_mtu` (5.12+)

## Commonly used kfuncs

Declare them as externs with `__ksym` (libbpf resolves them at load time):
```c
extern struct task_struct *bpf_task_from_pid(s32 pid) __ksym;
extern void bpf_task_release(struct task_struct *p) __ksym;
```
Mark optional ones `__ksym __weak` and check `bpf_ksym_exists(bpf_task_from_pid)` before calling (libbpf 1.2+).

- Tasks and cgroups: `bpf_task_from_pid`, `bpf_task_acquire` / `bpf_task_release` (6.2+),
  `bpf_cgroup_from_id`, `bpf_cgroup_acquire` / `bpf_cgroup_release`
- Objects and data structures: `bpf_obj_new` / `bpf_obj_drop`, `bpf_list_push_front|back`,
  `bpf_list_pop_front|back`, `bpf_rbtree_add` / `bpf_rbtree_remove` / `bpf_rbtree_first` (6.2+/6.3+),
  `bpf_refcount_acquire` (6.4+)
- Iterators: `bpf_iter_num_new|next|destroy` (behind the `bpf_for` / `bpf_repeat` macros, 6.4+),
  `bpf_iter_task_*`, `bpf_iter_css_*` (6.7+)
- Dynptrs: `bpf_dynptr_from_skb` / `bpf_dynptr_from_xdp` (6.4+), `bpf_dynptr_slice[_rdwr]`:
  safe variable-length packet access
- Crypto and hashing: `bpf_crypto_encrypt|decrypt` (6.10+)
- Locks: `bpf_res_spin_lock` (6.15+)
- Misc: `bpf_rcu_read_lock` / `unlock` (6.2+), `bpf_cpumask_*` (6.3+), `bpf_get_file_xattr` (6.8+),
  `bpf_path_d_path` (6.12+)
- sched_ext: `scx_bpf_*` (6.12+)

## Rules for acquired references

Anything returned by an `*_acquire`, `*_from_*`, `bpf_sk_lookup_*` or `bpf_obj_new` call is a
reference the verifier tracks. It must be released (or stored as a kptr in a map with
`bpf_kptr_xchg`) on every path, or the load fails with `Unreleased reference`.

## Which helper can each program type call?

- Packet-changing helpers are limited to XDP, TC, lwt and sk_skb.
- `bpf_override_return` needs `CONFIG_BPF_KPROBE_OVERRIDE` and a function on the error-injection
  list. Treat it as a testing tool, not something to ship.
- `bpf_probe_write_user` logs a warning in dmesg and is blocked by lockdown. Never use it in production.
- Sleepable-only: `bpf_copy_from_user`, `bpf_ima_*`, `bpf_get_file_xattr`; programs with `.s` sections.
- Check on the target: `bpftool feature probe kernel | grep -A200 "eBPF helpers supported for program type kprobe"`.
