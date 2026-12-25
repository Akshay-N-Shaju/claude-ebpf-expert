# Performance

## Measure first
```bash
sysctl -w kernel.bpf_stats_enabled=1
bpftool prog show name X            # run_time_ns / run_cnt = average ns per run
bpftool prog profile name X duration 10 cycles instructions llc_misses
perf top / perf record -a -g        # BPF programs show as bpf_prog_<tag>_<name>
```
Compare with the workload's baseline throughput or latency, with and without the program attached.

## Costs, from cheapest
1. The program not running at all (pick a narrower hook, or filter in the kernel before the hook
   with attach cookies or per-cgroup attachment)
2. An early `return 0` after a cheap filter (pid, cgroup id, port)
3. Per-CPU array / per-CPU hash updates
4. Shared hash updates (atomics, cache-line contention)
5. Ring buffer records (memory copy, wakeups)
6. `bpf_get_stack*`, string reads, `bpf_d_path`
7. `bpf_printk` (never in production)

## Rules
- **Filter early.** Put the cheapest, most selective check first.
- **Aggregate in the kernel.** Histograms (log2 buckets in an array), counters per key. Send
  summaries, not events.
- **Per-CPU maps for hot counters.** User space sums over CPUs
  (`libbpf_num_possible_cpus()`).
- **Batch wakeups.** Submit ringbuf records with `BPF_RB_NO_WAKEUP` and force a wakeup every N
  records or when `bpf_ringbuf_query(&rb, BPF_RB_AVAIL_DATA)` passes a threshold. In user space,
  poll with a timeout.
- **Hook choice:** fentry is about 2–5× cheaper than kprobe; tp_btf is cheaper than a classic
  tracepoint; XDP is cheaper than TC for drops.
- **Kernel-side maps sized right.** Preallocated hashes avoid allocation at runtime; LRU has a cost
  on insert.
- **Avoid bpf_get_current_comm in hot paths.** Cache per-pid data in task storage.
- **XDP:** use native mode, keep the program small, use `bpf_redirect_map` with DEVMAP/CPUMAP, avoid
  helpers that linearize packets, and consider AF_XDP for user-space packet processing.
- **Sampling:** for very high event rates, sample (`bpf_get_prandom_u32() % N == 0`) and scale up.

## Profiling tools built on eBPF
- CPU profile: perf_event at 49–99 Hz per CPU, with `bpf_get_stackid` into a STACK_TRACE map
  and counts keyed by stack id. Symbolize in user space (blazesym for C/Rust).
- Off-CPU time: `tp_btf/sched_switch`. Record the switch-out time per tid in task storage, and add
  the delta to a histogram on switch-in.
- Latency: fentry + fexit on the same function, with the start timestamp in a hash keyed by tid.
