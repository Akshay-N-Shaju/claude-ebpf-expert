# The verifier: how it thinks and how to fix rejections

## How it works (what you need to know to fix errors)
- It walks **every path** through the program, instruction by instruction, tracking the type of
  each register (scalar, pointer to ctx, map value, packet, stack, BTF object...) and, for
  scalars, their min/max range and known bits.
- A pointer can be dereferenced only when its type allows it and the offset is **proven** in
  bounds on that path. Proofs come from comparisons (`if (p + 8 > data_end)`), masks (`i &= 63`)
  and the types of constants.
- A branch check helps only the path it guards. If the compiler moves the check or copies the
  value into another register, the proof can be lost. That is why "the check is right there"
  errors happen.
- Limits: 1M processed instructions, 512 bytes of stack, 8 levels of bpf-to-bpf calls,
  33 tail calls, and a limit on the number of states kept per instruction.

## Getting a useful log
- libbpf: `LIBBPF_LOG_LEVEL=debug`, or `open_opts.kernel_log_level = 2` (verbose), `4` (stats)
- bpftool: `bpftool -d prog load x.bpf.o /sys/fs/bpf/x`
- Aya: `EbpfLoader::new().verifier_log_level(VerifierLogLevel::VERBOSE)`
- veristat: `veristat -v x.bpf.o` (verbose), `veristat x.bpf.o` (stats per program)
- Compile with `-g` so the log shows source lines (`; e->pid = pid; @ file.bpf.c:42`).
- Read the log **from the bottom up**: the last lines show the failing instruction, and the
  register state above it shows what the verifier believed.
- Run `scripts/explain_verifier_log.py <log>` for a first diagnosis.

## Error → cause → fix

**`R0 invalid mem access 'map_value_or_null'`**
Used a lookup or reserve result without a NULL check. Check it right after the call.

**`R1 invalid mem access 'scalar'`** (older kernels: `'inv'`)
Dereferenced something the verifier sees as a number. In kprobes, kernel pointers from pt_regs are
scalars, so read them with `BPF_CORE_READ` / `bpf_probe_read_kernel`. Also caused by casting an
integer to a pointer, or by losing pointer type through a spill to the stack.

**`invalid access to packet, off=14 size=20, R3(id=0,off=14,r=14)`**
`r=14` means only 14 bytes were proven. Check the end of the header you actually read:
`if ((void *)(ip + 1) > data_end)`. For variable header lengths (IPv4 IHL, TCP options):
```c
__u32 ihl = ip->ihl * 4;
if (ihl < sizeof(*ip)) return XDP_DROP;
struct tcphdr *tcp = (void *)ip + ihl;
if ((void *)(tcp + 1) > data_end) return XDP_PASS;   /* check after the add */
```

**`R2 min value is negative, either use unsigned or 'var &= const'`**
**`R2 unbounded memory access, make sure to bounds check any such access`**
The length or offset has no proven range. Use unsigned types and clamp before use:
```c
__u32 len = ...;
if (len > sizeof(buf)) len = sizeof(buf);      /* upper bound */
bpf_probe_read_kernel(buf, len, src);          /* len also needs > 0 on some kernels: len & (SIZE-1) or if (len == 0) */
```
When clang "optimizes away" the clamp, use `asm volatile("" : "+r"(len));` or `barrier_var(len)`
after the clamp, or mask with `len &= (POW2 - 1)`.

**`invalid access to map value, value_size=64 off=64 size=1`**
Index into an array field without a bound. Check it: `if (i >= ARRAY_LEN) return 0;` and use
the same variable for the access.

**`back-edge from insn X to Y`** (pre-5.3) / **`infinite loop detected`**
Bound the loop with a constant, use `bpf_loop`, or `#pragma unroll` on old kernels.

**`BPF program is too large. Processed 1000001 insn`**
**`The sequence of 8193 jumps is too complex`**
Path explosion. Fixes, in order:
1. Lower loop bounds; move loop bodies into a `bpf_loop` callback (verified once).
2. Make big helper functions `static __noinline` (a global function is verified once, separately).
3. Cut branches that split state: compute flags up front, avoid long if/else chains on data.
4. Split the work across tail calls.
5. Measure with `veristat` before and after each change.

**`combined stack size of 3 calls is 544. Too large`**
Stack over 512 across the call chain. Move buffers to a per-CPU array map. With tail calls
plus bpf-to-bpf calls, each subprogram is limited to 256 bytes.

**`invalid indirect read from stack R2 off -40+4 size 16`**
Passed a struct with uninitialized bytes (usually padding) to a helper or as a map key.
Use `struct key k = {};` or `__builtin_memset(&k, 0, sizeof(k))` before filling fields.

**`Unreleased reference id=2 alloc_insn=10`**
A reference (ringbuf record, socket, task, kptr, obj_new) leaks on some path. Release it on every
exit. A single `goto out;` cleanup label helps.

**`R1 type=scalar expected=map_ptr`** (or `fp`, `ctx`, `ptr_to_btf_id`)
Wrong helper argument: passed `map` instead of `&map`, a value instead of a pointer, or a pointer
from the wrong place (some helpers need stack or map memory, not packet memory).

**`invalid bpf_context access off=X size=Y`**
Wrong ctx type for the program, a field this program type cannot read, or a read of the wrong
width. Use the SEC-appropriate context struct and the libbpf macros (`BPF_KPROBE`,
`PT_REGS_PARM1`).

**`dereference of modified ctx ptr R1 off=8 disallowed`**
Do not add offsets to `ctx`. Read fields as `ctx->field` and copy them out first.

**`At program exit the register R0 has smin=... should have been in [0, 1]`**
Return only values allowed for the program type (cgroup: 0/1; LSM: 0 or a negative errno;
XDP: an XDP action).

**`cannot call GPL-restricted function from non-GPL compatible program`**
Fix the license section (lint LIC001/LIC002).

**`unknown func bpf_xxx#NN`**, **`program of this type cannot use helper`**,
**`calling kernel function xxx is not allowed`**
The helper or kfunc is missing from this kernel or not allowed for this program type. See
`helpers-kfuncs.md` and `kernel-compat.md`; probe for it and fall back.

**`func#1 @X doesn't have BTF`** / `missing btf func_info`
Compiled without `-g`. Rebuild with `-g -O2`.

**`R6 !read_ok`**
A register is read before being written, usually because a path falls through without setting
a variable. Initialize variables at declaration.

## Patterns that keep the verifier happy
- One bounds check per header, right before its first use. Reuse the checked pointer.
- Clamp, then use, in the same basic block, on the same variable.
- Zero-initialize structs used as map keys or helper buffers.
- Keep `__always_inline` for tiny helpers; use `__noinline` global functions for large repeated code.
- Compare pointers, not lengths, for packets (`ptr + size > data_end`). Pointer math on packet
  pointers is tracked better than integer lengths.
- For strings: read with `bpf_probe_read_*_str` into a fixed buffer, then scan with a constant-bound loop.
- When a check "should" work but doesn't, look at the disassembly:
  `llvm-objdump -d -S --no-show-raw-insn x.bpf.o`. Clang may have reordered or merged it.
