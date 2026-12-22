#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Explain a BPF verifier or libbpf load error log.

Usage:
  explain_verifier_log.py LOGFILE       # or pipe the log on stdin: ... 2>&1 | explain_verifier_log.py -

It finds known error messages, shows the source line and instruction the
verifier stopped at (when the log has BTF line info), and suggests a fix.
Get full logs with libbpf's `kernel_log_level = 1|2` (or LIBBPF_LOG_LEVEL=debug),
`bpftool -d prog load`, or Aya's `EbpfLoader::verifier_log_level`.
"""

import re
import sys

PATTERNS = [
    (r"invalid mem access '(map_value_or_null|ptr_or_null_|.*_or_null)'",
     "Pointer dereferenced before a NULL check (map lookup, ringbuf reserve or storage get).",
     "Add `if (!ptr) return 0;` right after the call, before any use. Lint rule NUL001."),
    (r"invalid mem access '(scalar|inv)'",
     "Dereferenced a value the verifier treats as a plain number, not a pointer. Common in kprobes, where kernel pointers are untrusted, or after casting an integer to a pointer.",
     "Read it with BPF_CORE_READ()/bpf_probe_read_kernel(), or switch to fentry/tp_btf for typed pointers. Lint rule CORE001."),
    (r"invalid access to packet, off=(-?\d+) size=(\d+)",
     "Packet read or write outside the range proven by a data_end check.",
     "Check `(void *)(hdr + 1) > data_end` on the same pointer and full size before the access, and again after any helper that changes the packet. Lint rule PKT001."),
    (r"min value is negative, either use unsigned or 'var &= const'",
     "An offset or size might be negative.",
     "Make the variable unsigned, or clamp it: `if (len < 0) return 0;` or `len &= MAX - 1`."),
    (r"unbounded memory access, make sure to bounds check",
     "A variable offset or size has no proven upper bound.",
     "Clamp it before use: `if (off > MAX) return 0;` or mask it with `off &= (POW2 - 1)`."),
    (r"invalid access to map value, value_size=(\d+) off=(-?\d+) size=(\d+)",
     "Access beyond the map value's size (often an index into an array field).",
     "Bounds-check the index against the array length before indexing."),
    (r"math between map_value pointer and register with unbounded min value",
     "Pointer arithmetic with a variable that has no lower bound.",
     "Use an unsigned type and clamp the upper bound before adding it to the pointer."),
    (r"back-edge from insn|infinite loop detected|loop detected",
     "The verifier found a loop it cannot prove ends (or the kernel is older than 5.3).",
     "Use a constant bound, clamp the variable bound, or use bpf_loop()/bpf_for(). Lint rules LOOP001/LOOP002."),
    (r"BPF program is too large|processed (100000[1-9]|\d{8,}) insns?|The sequence of \d+ jumps is too complex",
     "Verifier complexity limit reached (1M processed instructions, or too many branch states).",
     "Lower loop bounds, move loop bodies into bpf_loop() callbacks, split into tail calls or bpf-to-bpf subprograms, and stop clang unrolling big loops (`#pragma unroll` off). Measure with veristat."),
    (r"combined stack size of \d+ calls is \d+\. Too large|stack (depth|size) .*(exceed|too large)|invalid (write|read) to stack R10 off=-(5[2-9]\d|[6-9]\d\d|\d{4,})",
     "Stack usage is over 512 bytes (or over 256 per subprogram when mixed with tail calls).",
     "Move large locals into a PERCPU_ARRAY scratch map or reserve them in the ring buffer. Lint rule MEM002."),
    (r"invalid indirect read from stack|invalid read from stack .* uninit",
     "Passed uninitialized stack memory to a helper or map (padding bytes count).",
     "Zero the struct first: `struct key k = {};` or `__builtin_memset(&k, 0, sizeof(k));`."),
    (r"R(\d+) !read_ok",
     "Read a register that was never set. Often a function with a missing return path, or an argument the compiler optimized away.",
     "Make sure every path returns a value, and compile with -O2 -g."),
    (r"Unreleased reference id=\d+",
     "A reference (ringbuf reservation, socket lookup, kptr, bpf_obj_new) was not released on some path.",
     "Call bpf_ringbuf_submit/discard, bpf_sk_release or bpf_obj_drop on every path, early returns included. Lint rule RB001."),
    (r"cannot call GPL-restricted function from non-GPL compatible program",
     "The program uses a GPL-only helper but its license section is not GPL-compatible.",
     'Set `char LICENSE[] SEC("license") = "GPL";` or "Dual BSD/GPL". Lint rules LIC001/LIC002.'),
    (r"unknown func (\w+)#(\d+)",
     "This kernel does not have that helper (too old, or not built in).",
     "Check references/kernel-compat.md. Probe with libbpf_probe_bpf_helper() and fall back, or raise the minimum kernel."),
    (r"program of this type cannot use helper (\w+)#\d+",
     "That helper is not allowed for this program type.",
     "Check references/helpers-kfuncs.md; pick a program type that allows it, or pass data through a map."),
    (r"calling kernel function (\w+) is not allowed",
     "kfunc not allowed for this program type, or not exported on this kernel.",
     "Check the kfunc's allowed program types and kernel version; sleepable kfuncs need a sleepable (.s) program."),
    (r"R(\d+) type=(\w+) expected=([\w, ]+)",
     "Wrong argument type for a helper (e.g. a scalar where a pointer to the map or stack is expected).",
     "Pass the right kind: `&map` for map args, a pointer to stack or map memory for buffers, a constant for flags."),
    (r"invalid bpf_context access off=(\d+) size=(\d+)",
     "Read a context field that does not exist, or used the wrong size or offset (e.g. a narrow read of a ctx field).",
     "Use the correct context type for the program (struct xdp_md, __sk_buff, pt_regs...) and the PT_REGS_* / BPF_KPROBE macros."),
    (r"dereference of modified ctx ptr",
     "Did arithmetic on the ctx pointer, then dereferenced it.",
     "Read ctx fields directly (`ctx->field`); copy values out before doing arithmetic."),
    (r"pointer arithmetic on (\w+) prohibited",
     "Pointer arithmetic is not allowed on this pointer type (e.g. on *_or_null before the NULL check).",
     "Do the NULL check first, or do the arithmetic on a different pointer."),
    (r"function calls are not allowed while holding a lock|bpf_spin_unlock is missing",
     "Called a function while holding bpf_spin_lock, or never released it.",
     "Keep the locked section to plain loads and stores, and unlock on every path."),
    (r"At program exit the register R0 has (value|unknown scalar value|.*) should have been in",
     "The return value is outside the range allowed for this program type.",
     "Return a valid code: XDP_*, TC_ACT_*, 0/1 for cgroup programs, 0/-errno for LSM."),
    (r"last insn is not an exit or jmp",
     "The program does not end in a return. Usually built without optimization or a path falls off the end.",
     "Compile with `clang -O2 -g -target bpf` and make sure every path returns."),
    (r"the prog does not allow writes to packet data|cannot write into (packet|ctx)",
     "This program type cannot modify the packet or context.",
     "Use XDP or TC for packet rewrites; for sockets use helpers instead of direct writes."),
    (r"misaligned (stack|packet|value) access",
     "An unaligned access that is not allowed on this architecture.",
     "Read through a suitably aligned struct, or copy with __builtin_memcpy into a local."),
    (r"relo #\d+: .*(failed|no matching targets)|failed to resolve CO-RE relocation|<invalid CO-RE relocation>|bad CO-RE relocation",
     "CO-RE relocation failed: the field or type does not exist on this kernel (renamed, moved, or config-dependent).",
     "Guard with bpf_core_field_exists()/bpf_core_type_exists() and handle both layouts with `___suffix` struct flavors."),
    (r"failed to find BTF for extern|failed to find valid kernel BTF|vmlinux BTF is not found",
     "No BTF on the target kernel, so CO-RE cannot relocate.",
     "Enable CONFIG_DEBUG_INFO_BTF, or ship a BTF file from BTFHub and pass it via `btf_custom_path` (libbpf) / `Btf::parse_file` (Aya)."),
    (r"(failed to create|cannot create) (kprobe|perf_event|link).*(No such file|-ENOENT|-2)|No such file or directory.*attach",
     "The attach target does not exist: function inlined, renamed, missing from this kernel, or the tracepoint name is wrong.",
     "Check /proc/kallsyms, /sys/kernel/tracing/available_filter_functions, or /sys/kernel/tracing/events; choose a different hook or a tracepoint."),
    (r"Operation not permitted|-EPERM|error -1\b",
     "Not enough privilege, or (kernel < 5.11) the memlock rlimit is too low.",
     "Run as root or grant CAP_BPF + CAP_PERFMON/CAP_NET_ADMIN; on older kernels raise RLIMIT_MEMLOCK (libbpf 1.0 does this automatically). LSM programs also need 'bpf' in the lsm= boot list."),
    (r"Argument list too long|-E2BIG",
     "Program or map too big, or a map is full (hash update returns -E2BIG).",
     "For maps, raise max_entries or use LRU_HASH; for programs, see the complexity fix above."),
    (r"Device or resource busy|-EBUSY",
     "Something is already attached there (e.g. another XDP program on the interface).",
     "Detach it first (`ip link set dev X xdp off`, `bpftool net`), or use multi-attach (tcx, bpf_link, libxdp dispatcher)."),
]


def last_context(lines, idx):
    """Return the nearest source line ('; ...' from BTF line info) and instruction before idx."""
    src = insn = None
    for ln in reversed(lines[:idx + 1]):
        s = ln.strip()
        if insn is None and re.match(r"^\d+:\s*\(", s):
            insn = s
        if src is None and s.startswith("; ") and not s.startswith("; R"):
            src = s[2:]
        if src and insn:
            break
    return src, insn


def explain(text):
    lines = text.splitlines()
    hits = []
    for i, ln in enumerate(lines):
        for pat, why, fix in PATTERNS:
            if re.search(pat, ln):
                src, insn = last_context(lines, i)
                hits.append((i + 1, ln.strip(), why, fix, src, insn))
                break
    stats = re.search(r"processed (\d+) insns? \(limit (\d+)\).*?max_states_per_insn (\d+).*?total_states (\d+)", text)
    return hits, stats


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    text = sys.stdin.read() if sys.argv[1] == "-" else open(sys.argv[1], encoding="utf-8", errors="replace").read()
    hits, stats = explain(text)
    if not hits:
        print("No known error pattern found. Get the full log (log level 2) and look at the last lines before the error;"
              " see references/verifier.md.")
        return 1
    seen = set()
    for lineno, msg, why, fix, src, insn in hits:
        if (msg, why) in seen:
            continue
        seen.add((msg, why))
        print(f"log line {lineno}: {msg}")
        if src:
            print(f"  source:  {src}")
        if insn:
            print(f"  insn:    {insn}")
        print(f"  cause:   {why}")
        print(f"  fix:     {fix}\n")
    if stats:
        print(f"verifier stats: processed {stats.group(1)} of {stats.group(2)} insns, "
              f"max_states_per_insn {stats.group(3)}, total_states {stats.group(4)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
