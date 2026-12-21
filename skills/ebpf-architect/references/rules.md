# eBPF rules and the lint IDs that check them

Every kernel-side eBPF source must follow these rules. `scripts/ebpf_lint.py` checks them.
Each rule below lists its ID, level, the reason for it, and how to comply.

- **error**: the program will not build, load, or pass the verifier, or is unsafe. Fix it before going on.
- **warning**: likely to fail the verifier later, hurt portability, or cost performance. Fix it, or
  suppress it with a reason.
- **info**: something to be aware of.

Suppress one finding with a comment on the same line or the line above it:
`// ebpf-lint: ignore[LOOP002] bound clamped by the caller`. Always give the reason.

## Licensing

**LIC001 (error): license section required.**
The kernel reads the `license` ELF section at load time. Without a GPL-compatible license, every
GPL-only helper is refused (`cannot call GPL-restricted function from non-GPL compatible program`).
- C: `char LICENSE[] SEC("license") = "Dual BSD/GPL";`
- Aya: `#[unsafe(link_section = "license")] #[unsafe(no_mangle)] static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";`
  (Rust editions before 2024 write `#[link_section = "license"]` and `#[no_mangle]`.)

**LIC002 (error): GPL-only helper with a non-GPL license.**
GPL-compatible strings are exactly: `GPL`, `GPL v2`, `GPL and additional rights`, `Dual BSD/GPL`,
`Dual MIT/GPL`, `Dual MPL/GPL`. GPL-only helpers include `bpf_probe_read*`, `bpf_trace_printk`/`bpf_printk`,
`bpf_perf_event_output`, `bpf_get_stack`, `bpf_get_stackid`, `bpf_get_current_task`,
`bpf_override_return`, `bpf_send_signal` and `bpf_probe_write_user`. Most kfuncs are GPL-only as well.

**LIC003 (warning): SPDX header.**
Start every source with `// SPDX-License-Identifier: <id>`. Kernel-side code is normally
`GPL-2.0 OR BSD-3-Clause` (C, the libbpf convention) or `MIT OR GPL-2.0` (Aya convention).
User-space code can be any license.

**LIC004 (warning): SPDX and license section disagree.**
A `Dual BSD/GPL` object whose file says `MIT` confuses anyone auditing it. Make them match.

**LIC005 (error): Rust license string must end in `\0`.**
The kernel reads a C string; without the NUL it reads past the end.

## Memory and stack

**MEM001 (error): no heap allocation.** There is no `malloc`, `kmalloc`, `Vec`, `Box` or `String`.
Use instead:
- a `PERCPU_ARRAY` with one entry as scratch space (the standard pattern for large buffers)
- `bpf_ringbuf_reserve()`, which writes straight into the ring buffer with no copy
- `bpf_obj_new()` / `bpf_obj_drop()` with `bpf_list_head` or `bpf_rb_root` for kernel-managed
  objects (6.2+, needs BTF, must be GPL)
- `BPF_MAP_TYPE_ARENA` (6.9+) for a shared heap

**MEM002 (error over 512 bytes, warning from 256): stack limit.**
A BPF program has 512 bytes of stack, counting all locals and the stack of every function it calls
(tail calls and bpf-to-bpf calls share a combined limit). Clang may also spill registers.
Keep locals small; move buffers to a per-CPU scratch map.

```c
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct big_buf); } scratch SEC(".maps");
__u32 zero = 0;
struct big_buf *b = bpf_map_lookup_elem(&scratch, &zero);
if (!b) return 0;
```

**MEM003 (error): no floating point.** BPF has no FP instructions. Use fixed point: store
`value * 1000` or compute ratios in user space.

**MEM004 (error): no libc.** No `strlen`, `strcmp`, `printf` or `sprintf`. Use
`bpf_probe_read_kernel_str` (which returns the length), `bpf_strncmp` (5.17+), `bpf_snprintf`
(5.13+), or bounded byte loops.

**MEM005 (warning): `memcpy`/`memset` need constant sizes.** Clang inlines `__builtin_memcpy` only for
constant sizes. For variable sizes, use `bpf_probe_read_kernel(dst, len & MASK, src)`.

**MEM006 (error): no variable-length arrays.** Every stack object must have a size known at compile time.

## Pointer safety

**NUL001 (error) / NUL002 (warning): check the result of every call that can return NULL.**
`bpf_map_lookup_elem`, `bpf_ringbuf_reserve`, `bpf_*_storage_get` and `bpf_obj_new` can return NULL.
The verifier rejects any dereference before a check (`R0 invalid mem access 'map_value_or_null'`).
In Aya the API returns `Option`, so use `if let Some(v) = ...`.

**CORE001 (warning): read kernel memory with CO-RE in kprobe and tracepoint programs.**
In kprobe, kretprobe, raw_tp and classic tracepoint programs, kernel pointers are untrusted. Read
them with `BPF_CORE_READ(task, real_parent, tgid)`, which also relocates field offsets so one binary
runs on many kernels. fentry/fexit, tp_btf and LSM programs get typed BTF pointers and may read them
directly (`task->real_parent->tgid`).

## Loops

**LOOP001 (warning): no unbounded loops.** The verifier must prove that every loop ends (5.3+
accepts bounded loops; older kernels need `#pragma unroll`). In order of preference:
1. a constant bound: `for (i = 0; i < MAX; i++)`
2. clamp a variable bound first: `if (n > MAX) n = MAX;` then loop to `n`, or loop to `MAX` and
   `break` when `i >= n`
3. `bpf_loop(nr, cb, ctx, 0)` (5.17+) for large counts; the callback body is verified once
4. open-coded iterators `bpf_for(i, 0, n)` / `bpf_repeat(n)` (6.4+)

**LOOP002 (warning): loop bound is not a constant.** See option 2 above. Each verified iteration
adds to the 1M-instruction verifier budget, so big constant bounds can fail too; use `bpf_loop` for them.

**LOOP003 (info): goto.** A backward jump is a loop. Only jump forward, to cleanup labels.

## Ring buffers

**RB001 (error) / RB002 (warning): submit or discard every reservation.**
A successful `bpf_ringbuf_reserve()` creates a reference the verifier tracks. Every path, including
early returns, must call `bpf_ringbuf_submit()` or `bpf_ringbuf_discard()`, or the load fails with
`Unreleased reference`.

## Packet access

**PKT001 (error): bounds-check before every packet read.**
In XDP, TC, sk_skb and cgroup_skb programs, check the pointer against `data_end` before any read:
```c
struct ethhdr *eth = data;
if ((void *)(eth + 1) > data_end) return XDP_PASS;
```
The check has to be on the same pointer you dereference, and for the full size you read.

**PKT002 (info): helpers that change the packet invalidate pointers.** After `bpf_xdp_adjust_head`,
`bpf_skb_pull_data`, `bpf_skb_change_*` and similar helpers, reload `data` and `data_end` from `ctx`
and check bounds again.

## Maps

**MAP001 (error):** every BTF map needs `__uint(type, ...)`.
**MAP002 (error):** `max_entries` is required (except PERF_EVENT_ARRAY, where libbpf uses the
number of CPUs, and local storage maps, which must be 0).
**MAP003 (error):** the ring buffer size must be a power of two and a multiple of the page size (4096).
**MAP004 (error):** task, inode, sk and cgroup storage maps need `BPF_F_NO_PREALLOC`.
**MAP005 (error):** `struct bpf_map_def SEC("maps")` was removed in libbpf 1.0. Use BTF-defined maps.
**MAP006 (error):** hash, array and LPM maps need key and value types (`__type(key, ...)`), which
also gives bpftool pretty-printing.
**MAP007 (info):** a full HASH map rejects inserts with `-E2BIG`. Use LRU_HASH when evicting old
entries is acceptable.

## Sections

**SEC001 (warning):** a `.bpf.c` file without program sections loads nothing.
**SEC002 (warning):** an unknown section prefix means libbpf cannot work out the program type. See
`program-types.md` for valid names. A leading `?` (e.g. `SEC("?kprobe/...")`) turns autoload off.
**SEC003 (info):** a section without a target (`SEC("kprobe")`) cannot auto-attach. Attach it by hand.

## Headers

**INC001 (warning):** `vmlinux.h` already defines every kernel type. Also including `<linux/*.h>`
causes redefinition errors. Keep the `#define`s you need (e.g. `ETH_P_IP`, `TC_ACT_OK`) in a local header.

## Rust (Aya) crate rules

**RS001 / RS002 (error):** the eBPF crate root needs `#![no_std]` and `#![no_main]`.
**RS003 (error):** a `#[panic_handler]` is required: `fn panic(_: &PanicInfo) -> ! { loop {} }`. This
one `loop {}` is expected and the verifier never sees it, because panics must be optimized away.
**RS004 (warning):** `unwrap`, `expect` and `panic!` leave panic paths that often survive into BPF
code and fail to link or verify. Return an error value instead.

## Rules the linter cannot check (check them yourself)

- **Return codes:** XDP returns `XDP_*`, TC returns `TC_ACT_*`, LSM returns 0 or `-EPERM`, cgroup
  programs return 1 (allow) or 0 (deny).
- **Sleepable programs** (`.s` sections, e.g. `lsm.s/`, `fentry.s/`, `uprobe.s`) may call
  `bpf_copy_from_user`. Non-sleepable ones must not call sleeping kfuncs.
- **Spin locks:** `bpf_spin_lock` in a map value must not be held across helper calls or function
  calls, and must be released on every path.
- **Tail calls:** at most 33 nested tail calls. Stack is limited to 256 bytes when tail calls are
  mixed with bpf-to-bpf calls.
- **Verifier complexity:** 1M processed instructions per program. Check with `veristat`.
- **Concurrency:** maps are shared across CPUs. Use `__sync_fetch_and_add` or per-CPU maps for
  counters, never a plain `+=` on a shared hash value.
- **Privileges:** loading needs `CAP_BPF` plus `CAP_PERFMON` (tracing) or `CAP_NET_ADMIN`
  (networking), or root on kernels before 5.8.
