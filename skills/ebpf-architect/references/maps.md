# Maps

## Choosing a map type

- **Stream events to user space**: `RINGBUF` (5.8+). One buffer shared by all CPUs, events stay
  in order, reserve/submit with no extra copy, and epoll wakeups. Fall back to
  `PERF_EVENT_ARRAY` only for kernels before 5.8.
- **Counters by key** (pid, IP, syscall id): `HASH`, or `PERCPU_HASH` when updates are hot
  (no atomics needed; user space sums across CPUs).
- **Unbounded key space** (flows, pids over time): `LRU_HASH` / `LRU_PERCPU_HASH`, which evict
  old entries instead of failing inserts.
- **Dense integer keys** (0..N): `ARRAY` / `PERCPU_ARRAY`. Preallocated, lookups never fail, and
  entries cannot be deleted.
- **Scratch space bigger than the stack**: `PERCPU_ARRAY` with `max_entries = 1`.
- **Config from user space**: `const volatile` globals (`.rodata`, set before load) for fixed
  settings; `ARRAY` or global variables in `.bss`/`.data` for settings that change at runtime.
- **IP prefix match** (CIDR allow/deny lists): `LPM_TRIE`, with key `struct { __u32 prefixlen; __u32 addr; }`
  and map_flags `BPF_F_NO_PREALLOC`.
- **Per-object state** that should disappear with the object: `TASK_STORAGE` (5.11+),
  `INODE_STORAGE` (5.10+), `SK_STORAGE` (5.2+), `CGRP_STORAGE` (6.2+). Better than a hash keyed
  by pid, which leaks when a process exits without you seeing it.
- **Stack traces**: `STACK_TRACE` with `bpf_get_stackid`, or `bpf_get_stack` into a ringbuf record.
- **Packet redirect**: `DEVMAP` / `DEVMAP_HASH` (to interfaces), `CPUMAP` (to CPUs), `XSKMAP` (AF_XDP sockets).
- **Socket redirect**: `SOCKMAP` / `SOCKHASH`.
- **Tail calls**: `PROG_ARRAY` with `bpf_tail_call(ctx, &jmp_table, idx)`.
- **Maps of maps**: `ARRAY_OF_MAPS` / `HASH_OF_MAPS`, to swap whole tables atomically (e.g. policy updates).
- **Probabilistic membership**: `BLOOM_FILTER` (5.16+).
- **Queues**: `QUEUE` / `STACK` (4.20+) with `bpf_map_push_elem` / `bpf_map_pop_elem`.
- **User to kernel messages**: `USER_RINGBUF` (6.1+) with `bpf_user_ringbuf_drain`.
- **Shared memory heap**: `ARENA` (6.9+), memory-mapped into both sides.

## BTF-defined map syntax (C)

```c
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow_key);
	__type(value, struct flow_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);   /* optional: pin in /sys/fs/bpf/<name> */
} flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);        /* bytes, power of 2, multiple of page size */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_state);
} task_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__array(values, int (void *));          /* lets you set up entries statically */
} jmp_table SEC(".maps") = { .values = { [0] = (void *)&stage0 } };
```

## Aya map syntax (Rust, kernel side)

```rust
#[map] static FLOWS: LruHashMap<FlowKey, FlowStats> = LruHashMap::with_max_entries(65536, 0);
#[map] static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);
#[map] static SCRATCH: PerCpuArray<Buf> = PerCpuArray::with_max_entries(1, 0);
#[map] static DENY: LpmTrie<u32, u8> = LpmTrie::with_max_entries(1024, BPF_F_NO_PREALLOC);
```
User side: `HashMap::try_from(ebpf.map_mut("FLOWS").unwrap())?`, `RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?`.

## Update semantics

- Flags: `BPF_ANY` (insert or replace), `BPF_NOEXIST` (insert only), `BPF_EXIST` (replace only).
- A value pointer from a lookup points straight into the map. Writes through it are visible at
  once, with no update call needed. Concurrent writers on other CPUs race: use
  `__sync_fetch_and_add(&v->count, 1)`, `bpf_spin_lock` in the value, or a per-CPU map.
- Hash deletes during iteration from user space: use `bpf_map_get_next_key` carefully, or
  batch ops (`bpf_map_lookup_and_delete_batch`, 5.6+) to drain atomically.
- HASH maps are preallocated by default, so max_entries × value size is allocated at creation.
  `BPF_F_NO_PREALLOC` saves memory but makes updates slower and able to fail under memory pressure.

## Sizing

- The ring buffer must cover the event rate × the user-space drain interval × event size, with
  headroom. Start at 256 KiB–16 MiB. Count drops: if `bpf_ringbuf_reserve` returns NULL,
  increment a per-CPU `drops` counter and report it.
- `max_entries` should be the worst-case live key count. For a full HASH, `bpf_map_update_elem`
  returns `-E2BIG`; check the return value and count failures.
- Memory is charged to the cgroup (memcg) on 5.11+, and to RLIMIT_MEMLOCK before that.

## Pinning and sharing

- Pin by name: `__uint(pinning, LIBBPF_PIN_BY_NAME)`, with the directory set by `pin_root_path`
  in `bpf_object_open_opts` (default `/sys/fs/bpf`).
- Reuse one map in another object: `bpf_map__reuse_fd(map, fd)` before load.
- Pinned maps survive the loader exiting. Remove them with `rm /sys/fs/bpf/<name>`.

## Reading maps from the shell

```bash
bpftool map list
bpftool map dump name flows          # pretty-printed with BTF
bpftool map lookup name flows key hex 0a 00 00 01
bpftool map update name cfg key 0 0 0 0 value 1 0 0 0
```
