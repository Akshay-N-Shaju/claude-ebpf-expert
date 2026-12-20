#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""ebpf_lint: rule checks for eBPF kernel-side sources, in C (libbpf) and Rust (Aya).

It catches rule breaks before the verifier or the loader does: license sections,
SPDX headers, loops, memory and stack use, null checks, ring buffer balance,
packet bounds checks, map definitions, section names and CO-RE reads.

The checks are heuristic text analysis, not a compiler. Treat every finding as
something to look at; the verifier has the final say.

Usage:
  ebpf_lint.py PATH [PATH ...] [--strict] [--format text|json] [--min-level info]

PATH can be a file or a directory. Directories are searched for *.bpf.c, *.bpf.h
and Rust files that use aya_ebpf. Exit status: 1 if any error is found (or any
warning, with --strict), else 0.

Silence one finding by putting `ebpf-lint: ignore[RULE]` in a comment on the
same line or the line above it, e.g. `// ebpf-lint: ignore[LOOP002]`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass

LEVELS = {"info": 0, "warning": 1, "error": 2}

# Strings the kernel accepts as GPL-compatible (kernel/module license_is_gpl_compatible).
GPL_COMPATIBLE = {
    "GPL",
    "GPL v2",
    "GPL and additional rights",
    "Dual BSD/GPL",
    "Dual MIT/GPL",
    "Dual MPL/GPL",
}

# Helpers whose kernel definition sets gpl_only = true.
GPL_ONLY_HELPERS_C = [
    "bpf_probe_read",
    "bpf_probe_read_str",
    "bpf_probe_read_kernel",
    "bpf_probe_read_kernel_str",
    "bpf_probe_read_user",
    "bpf_probe_read_user_str",
    "bpf_core_read",
    "bpf_core_read_str",
    "BPF_CORE_READ",
    "BPF_CORE_READ_STR_INTO",
    "bpf_trace_printk",
    "bpf_printk",
    "bpf_perf_event_output",
    "bpf_get_stackid",
    "bpf_get_stack",
    "bpf_get_current_task",
    "bpf_get_current_task_btf",
    "bpf_override_return",
    "bpf_send_signal",
    "bpf_probe_write_user",
]
GPL_ONLY_HELPERS_RS = [
    "bpf_probe_read",
    "bpf_probe_read_kernel",
    "bpf_probe_read_kernel_str_bytes",
    "bpf_probe_read_user",
    "bpf_probe_read_user_str_bytes",
    "bpf_printk",
    "bpf_get_current_task",
    "PerfEventArray",
    "StackTrace",
    "bpf_get_stackid",
    "bpf_override_return",
    "bpf_send_signal",
]

# libbpf section prefixes (libbpf.c section_defs). A section matches if it equals
# the prefix or starts with prefix + "/" (or the prefix already ends in "/").
KNOWN_SECTIONS = [
    "socket", "sk_reuseport", "sk_reuseport/migrate", "kprobe", "kretprobe",
    "kprobe.multi", "kretprobe.multi", "kprobe.session", "uprobe", "uretprobe",
    "uprobe.s", "uretprobe.s", "uprobe.multi", "uretprobe.multi", "uprobe.session",
    "uprobe.multi.s", "uretprobe.multi.s", "ksyscall", "kretsyscall", "usdt", "usdt.s",
    "tc", "tc/ingress", "tc/egress", "tcx", "tcx/ingress", "tcx/egress",
    "netkit/primary", "netkit/peer", "classifier", "action", "tracepoint", "tp",
    "raw_tracepoint", "raw_tp", "raw_tracepoint.w", "raw_tp.w", "tp_btf", "fentry",
    "fmod_ret", "fexit", "fentry.s", "fmod_ret.s", "fexit.s", "freplace", "lsm",
    "lsm.s", "lsm_cgroup", "iter", "iter.s", "syscall", "xdp.frags/devmap", "xdp/devmap",
    "xdp.frags/cpumap", "xdp/cpumap", "xdp.frags", "xdp", "perf_event", "lwt_in",
    "lwt_out", "lwt_xmit", "lwt_seg6local", "sockops", "sk_skb", "sk_skb/stream_parser",
    "sk_skb/stream_verdict", "sk_skb/verdict", "sk_msg", "lirc_mode2", "flow_dissector",
    "cgroup_skb/ingress", "cgroup_skb/egress", "cgroup/skb", "cgroup/sock_create",
    "cgroup/sock_release", "cgroup/sock", "cgroup/post_bind4", "cgroup/post_bind6",
    "cgroup/bind4", "cgroup/bind6", "cgroup/connect4", "cgroup/connect6",
    "cgroup/connect_unix", "cgroup/sendmsg4", "cgroup/sendmsg6", "cgroup/sendmsg_unix",
    "cgroup/recvmsg4", "cgroup/recvmsg6", "cgroup/recvmsg_unix", "cgroup/getpeername4",
    "cgroup/getpeername6", "cgroup/getpeername_unix", "cgroup/getsockname4",
    "cgroup/getsockname6", "cgroup/getsockname_unix", "cgroup/sysctl",
    "cgroup/getsockopt", "cgroup/setsockopt", "cgroup/dev", "struct_ops", "struct_ops.s",
    "sk_lookup", "netfilter",
]
DATA_SECTIONS = re.compile(r"^(license|version|\.maps|maps|\.rodata.*|\.data.*|\.bss.*|\.kconfig|\.ksyms)$")

# Sections where kernel pointers are untrusted and must be read with CO-RE / probe_read.
RAW_READ_SECTIONS = re.compile(r'SEC\(\s*"(kprobe|kretprobe|ksyscall|kretsyscall|tracepoint|tp|raw_tracepoint|raw_tp)[/"]')

ALLOC_C = re.compile(r"\b(malloc|calloc|realloc|free|kmalloc|kzalloc|kfree|vmalloc|vfree|alloca)\s*\(")
LIBC_C = re.compile(r"\b(strlen|strcmp|strncmp|strcpy|strncpy|strcat|strncat|sprintf|snprintf|printf|puts)\s*\(")
FLOAT_C = re.compile(r"\b(float|double)\b")
MEMFN_C = re.compile(r"(?<![\w])(memcpy|memset|memmove)\s*\(")

ALLOC_RS = re.compile(r"\b(Vec|Box|String|Rc|Arc|BTreeMap)\s*(::|<)|\b(vec|format)!|extern\s+crate\s+alloc\b")
FLOAT_RS = re.compile(r"\b(f32|f64)\b|\d(f32|f64)\b|(?<![\w.])\d+\.\d+(?![.\w])")

C_SCALAR_SIZES = {
    "char": 1, "__u8": 1, "u8": 1, "__s8": 1, "s8": 1, "bool": 1, "unsigned char": 1,
    "short": 2, "__u16": 2, "u16": 2, "__s16": 2, "s16": 2, "__be16": 2,
    "int": 4, "__u32": 4, "u32": 4, "__s32": 4, "s32": 4, "unsigned int": 4, "__be32": 4,
    "long": 8, "__u64": 8, "u64": 8, "__s64": 8, "s64": 8, "unsigned long": 8,
    "long long": 8, "unsigned long long": 8, "void *": 8,
}
RS_SCALAR_SIZES = {"u8": 1, "i8": 1, "u16": 2, "i16": 2, "u32": 4, "i32": 4,
                   "u64": 8, "i64": 8, "usize": 8, "isize": 8}

STACK_WARN = 256
STACK_LIMIT = 512

RS_PROGRAM_ATTRS = re.compile(
    r"#\[\s*(xdp|classifier|kprobe|kretprobe|uprobe|uretprobe|tracepoint|raw_tracepoint|"
    r"btf_tracepoint|fentry|fexit|lsm|cgroup_skb|cgroup_sock|cgroup_sock_addr|cgroup_sockopt|"
    r"cgroup_sysctl|cgroup_device|sock_ops|sk_msg|sk_skb|stream_parser|stream_verdict|"
    r"perf_event|socket_filter|sk_lookup|raw_tracepoint)\b"
)


@dataclass
class Finding:
    file: str
    line: int
    level: str
    rule: str
    message: str
    fix: str


# --------------------------------------------------------------------------- helpers

def strip_comments(src: str) -> str:
    """Blank out comments (keeping newlines and string literals) so line numbers hold."""
    out = []
    i, n = 0, len(src)
    state = None  # None, "line", "block", "str", "chr"
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state = "line"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; out.append("  "); i += 2; continue
            if c == '"':
                state = "str"
            elif c == "'" and re.match(r"'(\\.|[^\\'])'", src[i:i + 4]):
                state = "chr"
            out.append(c)
        elif state == "line":
            if c == "\n":
                state = None; out.append("\n")
            else:
                out.append(" ")
        elif state == "block":
            if c == "*" and nxt == "/":
                state = None; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " ")
        elif state in ("str", "chr"):
            out.append(c)
            if c == "\\" and nxt:
                out.append(nxt); i += 2; continue
            if (state == "str" and c == '"') or (state == "chr" and c == "'") or c == "\n":
                state = None
        i += 1
    return "".join(out)


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def safe_eval_int(expr: str):
    """Evaluate a size like `256 * 1024` or `1 << 24`. Return None if not a plain number."""
    expr = expr.strip().rstrip("uUlL")
    if not re.fullmatch(r"[\d\s*+()<>xXa-fA-FuUlL]+", expr):
        return None
    expr = re.sub(r"(?<=[0-9a-fA-F])[uUlL]+\b", "", expr)
    try:
        val = eval(expr, {"__builtins__": {}}, {})  # noqa: S307 - input limited to digits/operators
    except Exception:
        return None
    return val if isinstance(val, int) else None


def is_constant_bound(token: str) -> bool:
    token = token.strip().strip("()")
    if re.fullmatch(r"\d+[uUlL]*|0x[0-9a-fA-F]+", token):
        return True
    if re.fullmatch(r"[A-Z][A-Z0-9_]*", token):  # macro / const
        return True
    if token.startswith("sizeof") or token.startswith("ARRAY_SIZE"):
        return True
    return False


def function_body_mask(code: str) -> list[bool]:
    """For each character, True if it sits inside a function body (C).

    A top-level `{` counts as a function body when the last significant character
    before it is `)`. Struct/enum/initializer braces are not function bodies.
    """
    mask = [False] * len(code)
    depth = 0
    in_func = False
    last_sig = ""
    for i, c in enumerate(code):
        if c == "{":
            if depth == 0:
                in_func = last_sig == ")"
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                in_func = False
        mask[i] = in_func and depth > 0
        if not c.isspace():
            last_sig = c
    return mask


class Linter:
    def __init__(self, path: str, raw: str):
        self.path = path
        self.raw = raw
        self.code = strip_comments(raw)
        self.raw_lines = raw.splitlines()
        self.findings: list[Finding] = []

    def add(self, pos_or_line, level, rule, message, fix, is_line=False):
        line = pos_or_line if is_line else line_of(self.code, pos_or_line)
        if self._suppressed(line, rule):
            return
        if any(f.line == line and f.rule == rule for f in self.findings):
            return
        self.findings.append(Finding(self.path, line, level, rule, message, fix))

    def _suppressed(self, line: int, rule: str) -> bool:
        pat = re.compile(r"ebpf-lint:\s*ignore\[([A-Z0-9, ]+)\]")
        for ln in (line, line - 1):
            if 1 <= ln <= len(self.raw_lines):
                m = pat.search(self.raw_lines[ln - 1])
                if m and rule in [r.strip() for r in m.group(1).split(",")]:
                    return True
        return False

    # shared checks -----------------------------------------------------------

    def check_spdx(self):
        head = "\n".join(self.raw_lines[:3])
        m = re.search(r"SPDX-License-Identifier:\s*([^\s*/]+(?:\s+(?:OR|AND|WITH)\s+[^\s*/]+)*)", head)
        if not m:
            self.add(1, "warning", "LIC003", "missing SPDX license header in the first lines",
                     "add `// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause` (or your license) as line 1",
                     is_line=True)
            return None
        return m.group(1)

    def check_license_consistency(self, spdx, license_str, line):
        if spdx and license_str in GPL_COMPATIBLE and "GPL" not in spdx.upper():
            self.add(line, "warning", "LIC004",
                     f'kernel license "{license_str}" is GPL but the SPDX header says "{spdx}"',
                     "make the SPDX header match, e.g. `GPL-2.0 OR BSD-3-Clause` for \"Dual BSD/GPL\"",
                     is_line=True)

    def check_gpl_helpers(self, license_str, helpers, lic_line):
        if license_str is None or license_str in GPL_COMPATIBLE:
            return
        for h in helpers:
            m = re.search(r"\b" + re.escape(h) + r"\b", self.code)
            if m:
                self.add(m.start(), "error", "LIC002",
                         f'`{h}` is a GPL-only helper but the license "{license_str}" is not GPL-compatible; the kernel will refuse to load the program',
                         'use "GPL" or "Dual BSD/GPL" / "Dual MIT/GPL" as the license string')
                return

    def check_null_after(self, var_assign_re, what, use_extra=()):
        for m in var_assign_re.finditer(self.code):
            var = m.group("var")
            stmt_end = self.code.find(";", m.end())
            if stmt_end < 0:
                continue
            rest = self.code[stmt_end + 1: stmt_end + 2500]
            check = re.search(
                rf"!\s*\(?\s*{var}\b|\b{var}\s*[!=]=\s*(NULL|0|nullptr)\b|\bif\s*\(\s*{var}\s*[)&|]|\b{var}\s*&&|\bif\s*\(\s*likely\(\s*{var}|\bif\s*\(\s*unlikely\(\s*!\s*{var}",
                rest)
            use = re.search(rf"\b{var}\s*->|(?<![\w)\]])\*\s*{var}\b|\(\s*{var}\s*,|\b{var}\s*\[" +
                            "".join("|" + u.format(var=var) for u in use_extra), rest)
            if use and (not check or use.start() < check.start()):
                self.add(stmt_end + 1 + use.start(), "error", "NUL001",
                         f"`{var}` from {what} is used before a NULL check",
                         f"add `if (!{var}) return 0;` right after the call")
            elif not check and not use:
                self.add(m.start(), "warning", "NUL002",
                         f"no NULL check found for `{var}` from {what}",
                         f"check `if (!{var})` before using it")


# --------------------------------------------------------------------------- C

class CLinter(Linter):
    def run(self):
        spdx = self.check_spdx()
        self.check_license(spdx)
        self.check_sections()
        self.check_memory()
        self.check_stack()
        self.check_loops()
        self.check_null()
        self.check_ringbuf()
        self.check_packets()
        self.check_maps()
        self.check_core()
        self.check_includes()
        self.check_debug()
        return self.findings

    def is_header(self):
        return self.path.endswith(".h")

    def check_license(self, spdx):
        if self.is_header():
            return
        m = re.search(r'SEC\(\s*"license"\s*\)\s*=\s*"([^"]*)"', self.code)
        if not m:
            self.add(1, "error", "LIC001", 'missing license section; programs using GPL-only helpers will not load',
                     'add `char LICENSE[] SEC("license") = "GPL";` (or "Dual BSD/GPL")', is_line=True)
            return
        lic, line = m.group(1), line_of(self.code, m.start())
        self.check_license_consistency(spdx, lic, line)
        self.check_gpl_helpers(lic, GPL_ONLY_HELPERS_C, line)

    def check_sections(self):
        if self.is_header():
            return
        secs = [(s.group(1), s.start()) for s in re.finditer(r'SEC\(\s*"([^"]+)"\s*\)', self.code)]
        progs = [(s, p) for s, p in secs if not DATA_SECTIONS.match(s)]
        if not progs:
            self.add(1, "warning", "SEC001", "no program sections found",
                     'mark each program with SEC("<type>/<target>"), e.g. SEC("tp/syscalls/sys_enter_openat")',
                     is_line=True)
        for name, pos in progs:
            base = name[1:] if name.startswith("?") else name  # "?" = autoload off
            ok = any(base == k or base.startswith(k + "/") or (k.endswith("/") and base.startswith(k))
                     for k in KNOWN_SECTIONS)
            if not ok:
                self.add(pos, "warning", "SEC002", f'unknown section name "{name}"; libbpf will not know the program type',
                         "use a libbpf section prefix (see references/program-types.md)")
            elif base in ("kprobe", "kretprobe", "fentry", "fexit", "tracepoint", "tp", "lsm", "uprobe"):
                self.add(pos, "info", "SEC003", f'section "{name}" has no target, so it cannot auto-attach',
                         "give the target in the section, e.g. SEC(\"fentry/do_unlinkat\"), or attach it by hand")

    def check_memory(self):
        for m in ALLOC_C.finditer(self.code):
            self.add(m.start(), "error", "MEM001", f"`{m.group(1)}()` does not exist in BPF; there is no heap allocator",
                     "use a PERCPU_ARRAY scratch map, bpf_ringbuf_reserve(), or bpf_obj_new() (6.2+)")
        for m in FLOAT_C.finditer(self.code):
            self.add(m.start(), "error", "MEM003", "floating point is not supported in BPF programs",
                     "use integer or fixed-point arithmetic (e.g. scale by 1000)")
        for m in LIBC_C.finditer(self.code):
            fn = m.group(1)
            fix = {"strncmp": "use bpf_strncmp() (5.17+) or compare bytes in a bounded loop",
                   "strcmp": "use bpf_strncmp() (5.17+) or compare bytes in a bounded loop",
                   "printf": "use bpf_printk() for debugging only"}.get(fn, "use BPF helpers (bpf_probe_read_*_str, bpf_snprintf) or a bounded loop")
            self.add(m.start(), "error", "MEM004", f"`{fn}()` is a libc function and is not available in BPF", fix)
        for m in MEMFN_C.finditer(self.code):
            args = self.code[m.end(): self.code.find(")", m.end()) + 1]
            size = args.rsplit(",", 1)[-1].rstrip(") \n") if "," in args else ""
            if size and not (is_constant_bound(size) or safe_eval_int(size) is not None):
                self.add(m.start(), "warning", "MEM005",
                         f"`{m.group(1)}` with a non-constant size ({size.strip()}) cannot be inlined by clang",
                         "use __builtin_memcpy/__builtin_memset with a constant size, or bpf_probe_read_kernel for variable sizes")

    def check_stack(self):
        mask = function_body_mask(self.code)
        types = "|".join(sorted((re.escape(t) for t in C_SCALAR_SIZES), key=len, reverse=True))
        arr = re.compile(rf"(?<![\w.])(?:const\s+|volatile\s+|static\s+)*({types})\s+\**\s*(\w+)\s*\[\s*([^\]]+)\s*\]")
        for m in arr.finditer(self.code):
            if not mask[m.start()] or re.search(r"\bstatic\b", self.code[max(0, m.start() - 20): m.start()]):
                continue
            n = safe_eval_int(m.group(3))
            if n is None:
                if not is_constant_bound(m.group(3)):
                    self.add(m.start(), "error", "MEM006", f"variable-length array `{m.group(2)}` on the stack",
                             "use a fixed maximum size, or a per-CPU array map")
                continue
            size = n * C_SCALAR_SIZES[m.group(1)]
            if size > STACK_LIMIT:
                self.add(m.start(), "error", "MEM002",
                         f"`{m.group(2)}` is {size} bytes; the BPF stack is {STACK_LIMIT} bytes in total",
                         "move it to a PERCPU_ARRAY scratch map or reserve it in the ring buffer")
            elif size >= STACK_WARN:
                self.add(m.start(), "warning", "MEM002",
                         f"`{m.group(2)}` uses {size} of the {STACK_LIMIT}-byte stack",
                         "consider a PERCPU_ARRAY scratch map; large locals break as code grows")

    def check_loops(self):
        for m in re.finditer(r"\bwhile\s*\(\s*(1|true)\s*\)|\bfor\s*\(\s*[^;]*;\s*;\s*[^)]*\)", self.code):
            self.add(m.start(), "warning", "LOOP001",
                     "infinite loop construct; the verifier must prove it ends",
                     "use a constant bound, bpf_loop() (5.17+) or bpf_for() open-coded iterators (6.4+)")
        for m in re.finditer(r"\bfor\s*\(([^;]*);([^;]+);", self.code):
            cond = m.group(2)
            cm = re.search(r"(<=|<|>=|>|!=)\s*(.+)$", cond.strip())
            if cm and not is_constant_bound(cm.group(2)) and safe_eval_int(cm.group(2)) is None:
                self.add(m.start(), "warning", "LOOP002",
                         f"loop bound `{cm.group(2).strip()}` is not a constant",
                         "clamp it first (`if (n > MAX) n = MAX;`) and loop to MAX, or use bpf_loop()/bpf_for()")
        for m in re.finditer(r"\bwhile\s*\(([^)]*)\)", self.code):
            cond = m.group(1).strip()
            if cond in ("1", "true") or self.code[m.end():m.end() + 5].lstrip().startswith(";"):
                continue  # infinite (reported) or do-while tail
            self.add(m.start(), "warning", "LOOP002", f"while loop on `{cond}` has no visible constant bound",
                     "add a counter with a constant limit, or use bpf_loop()/bpf_for()")
        if re.search(r"\bgoto\s+\w+", self.code) and re.search(r"^\s*\w+:\s*$", self.code, re.M):
            m = re.search(r"\bgoto\s+\w+", self.code)
            self.add(m.start(), "info", "LOOP003", "goto found; a backward goto is a loop to the verifier",
                     "make sure every goto jumps forward")

    def check_null(self):
        lookup = re.compile(r"(?P<var>\w+)\s*=\s*(?:\([^)]*\)\s*)?(bpf_map_lookup_elem|bpf_map_lookup_percpu_elem|bpf_sk_storage_get|bpf_task_storage_get|bpf_inode_storage_get|bpf_cgrp_storage_get)\s*\(")
        self.check_null_after(lookup, "a map or storage lookup")
        reserve = re.compile(r"(?P<var>\w+)\s*=\s*(?:\([^)]*\)\s*)?bpf_ringbuf_reserve\s*\(")
        self.check_null_after(reserve, "bpf_ringbuf_reserve()")
        objnew = re.compile(r"(?P<var>\w+)\s*=\s*(?:\([^)]*\)\s*)?bpf_obj_new\s*\(")
        self.check_null_after(objnew, "bpf_obj_new()")

    def check_ringbuf(self):
        res = list(re.finditer(r"\bbpf_ringbuf_reserve\s*\(", self.code))
        done = re.findall(r"\bbpf_ringbuf_(submit|discard)\s*\(", self.code)
        if res and not done:
            self.add(res[0].start(), "error", "RB001",
                     "bpf_ringbuf_reserve() without bpf_ringbuf_submit() or bpf_ringbuf_discard()",
                     "submit or discard the record on every path after a successful reserve")
        elif res and len(done) < len(res):
            self.add(res[0].start(), "warning", "RB002",
                     f"{len(res)} reserve call(s) but only {len(done)} submit/discard call(s)",
                     "every path after a successful reserve must submit or discard")

    def check_packets(self):
        if not re.search(r'SEC\(\s*"\??(xdp|tc|tcx|classifier|action|netkit|sk_skb|lwt|cgroup_skb)', self.code):
            return
        m = re.search(r"ctx\s*->\s*data\b(?!_)", self.code)
        if m and not re.search(r"(>|>=|<|<=)\s*(\(\s*void\s*\*\s*\)\s*)?\(?\s*data_end|data_end\s*(<|<=|>|>=)", self.code):
            self.add(m.start(), "error", "PKT001", "packet data is read without a bounds check against data_end",
                     "before every access: `if ((void *)(hdr + 1) > data_end) return XDP_PASS;`")
        for m in re.finditer(r"\b(bpf_xdp_adjust_head|bpf_xdp_adjust_tail|bpf_xdp_adjust_meta|bpf_skb_pull_data|bpf_skb_change_head|bpf_skb_change_tail|bpf_skb_adjust_room|bpf_skb_change_proto|bpf_skb_vlan_push|bpf_skb_vlan_pop)\s*\(", self.code):
            self.add(m.start(), "info", "PKT002", f"`{m.group(1)}` invalidates packet pointers",
                     "reload data/data_end from ctx and re-check bounds after this call")

    def check_maps(self):
        if re.search(r"\bstruct\s+bpf_map_def\b|SEC\(\s*\"maps\"\s*\)", self.code):
            m = re.search(r"\bstruct\s+bpf_map_def\b|SEC\(\s*\"maps\"\s*\)", self.code)
            self.add(m.start(), "error", "MAP005", 'legacy `struct bpf_map_def SEC("maps")` is not supported by libbpf 1.0+',
                     'use BTF-defined maps: `struct { __uint(type, ...); ... } name SEC(".maps");`')
        for m in re.finditer(r"struct\s*\{(?P<body>[^{}]*)\}\s*(?P<name>\w+)\s*SEC\(\s*\"\.maps\"\s*\)", self.code):
            body, name = m.group("body"), m.group("name")
            tm = re.search(r"__uint\(\s*type\s*,\s*(BPF_MAP_TYPE_\w+)", body)
            if not tm:
                self.add(m.start(), "error", "MAP001", f"map `{name}` has no type",
                         "add `__uint(type, BPF_MAP_TYPE_...);`")
                continue
            mtype = tm.group(1)
            storage = mtype in ("BPF_MAP_TYPE_TASK_STORAGE", "BPF_MAP_TYPE_INODE_STORAGE",
                                "BPF_MAP_TYPE_SK_STORAGE", "BPF_MAP_TYPE_CGRP_STORAGE")
            me = re.search(r"__uint\(\s*max_entries\s*,\s*([^)]+)\)", body)
            if not me and mtype not in ("BPF_MAP_TYPE_PERF_EVENT_ARRAY",) and not storage:
                self.add(m.start(), "error", "MAP002", f"map `{name}` ({mtype}) has no max_entries",
                         "add `__uint(max_entries, N);` sized for the worst case")
            if storage and "BPF_F_NO_PREALLOC" not in body:
                self.add(m.start(), "error", "MAP004", f"storage map `{name}` needs map_flags BPF_F_NO_PREALLOC",
                         "add `__uint(map_flags, BPF_F_NO_PREALLOC);`")
            if mtype in ("BPF_MAP_TYPE_RINGBUF", "BPF_MAP_TYPE_USER_RINGBUF") and me:
                size = safe_eval_int(me.group(1))
                if size is not None and (size < 4096 or size & (size - 1)):
                    self.add(m.start(), "error", "MAP003",
                             f"ring buffer `{name}` size {size} must be a power of two and a multiple of 4096",
                             "use e.g. `256 * 1024`")
            needs_kv = mtype not in ("BPF_MAP_TYPE_RINGBUF", "BPF_MAP_TYPE_USER_RINGBUF",
                                     "BPF_MAP_TYPE_PERF_EVENT_ARRAY", "BPF_MAP_TYPE_PROG_ARRAY",
                                     "BPF_MAP_TYPE_QUEUE", "BPF_MAP_TYPE_STACK", "BPF_MAP_TYPE_BLOOM_FILTER",
                                     "BPF_MAP_TYPE_ARENA")
            has_key = re.search(r"__type\(\s*key\b|__uint\(\s*key_size\b", body)
            has_val = re.search(r"__type\(\s*value\b|__uint\(\s*value_size\b|__array\(\s*values\b", body)
            if needs_kv and not (has_key and has_val):
                self.add(m.start(), "error", "MAP006", f"map `{name}` is missing its key or value type",
                         "add `__type(key, ...);` and `__type(value, ...);`")
            if mtype == "BPF_MAP_TYPE_HASH" and me and (safe_eval_int(me.group(1)) or 0) >= 65536:
                self.add(m.start(), "info", "MAP007", f"large HASH map `{name}` fills up and then rejects inserts",
                         "consider LRU_HASH if old entries may be evicted")

    def check_core(self):
        if not RAW_READ_SECTIONS.search(self.code):
            return
        if re.search(r"BPF_CORE_READ|bpf_core_read|bpf_probe_read|BPF_PROBE_READ", self.code):
            return
        m = re.search(r"\b(?!ctx\b)[a-z_]\w*\s*->\s*\w+\s*->", self.code)
        if m:
            self.add(m.start(), "warning", "CORE001",
                     "kernel pointer chain read directly in a kprobe/tracepoint program",
                     "read kernel memory with BPF_CORE_READ(ptr, a, b) or use fentry/tp_btf, which allow direct reads")

    def check_includes(self):
        if '"vmlinux.h"' in self.code or "<vmlinux.h>" in self.code:
            m = re.search(r"#\s*include\s*<linux/(?!bpf\.h)[\w/]+\.h>", self.code)
            if m:
                self.add(m.start(), "warning", "INC001", "vmlinux.h mixed with <linux/...> headers causes type redefinitions",
                         "use only vmlinux.h plus bpf/ headers; copy needed #defines into a local header")

    def check_debug(self):
        m = re.search(r"\bbpf_(trace_)?printk\s*\(", self.code)
        if m:
            self.add(m.start(), "warning", "DBG001", "bpf_printk() is for debugging only (slow, global trace_pipe, GPL-only)",
                     "send data to user space through a ring buffer, or guard prints behind a `const volatile bool debug`")


# --------------------------------------------------------------------------- Rust (Aya)

class RustLinter(Linter):
    def run(self):
        spdx = self.check_spdx()
        root = bool(RS_PROGRAM_ATTRS.search(self.code)) or "#![no_std]" in self.code
        if root:
            self.check_crate_attrs()
            self.check_license(spdx)
        self.check_memory()
        self.check_stack()
        self.check_loops()
        self.check_ringbuf()
        self.check_packets()
        self.check_maps()
        self.check_panics()
        return self.findings

    def check_crate_attrs(self):
        if not RS_PROGRAM_ATTRS.search(self.code):
            return
        if not re.search(r"#!\[\s*no_std\s*\]", self.code):
            self.add(1, "error", "RS001", "eBPF crate root is missing `#![no_std]`",
                     "add `#![no_std]` at the top of the crate root", is_line=True)
        if not re.search(r"#!\[\s*no_main\s*\]", self.code):
            self.add(1, "error", "RS002", "eBPF crate root is missing `#![no_main]`",
                     "add `#![no_main]` at the top of the crate root", is_line=True)
        if not re.search(r"#\[\s*panic_handler\s*\]", self.code):
            self.add(1, "error", "RS003", "eBPF crate has no `#[panic_handler]`",
                     "add `#[panic_handler] fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }`", is_line=True)

    def check_license(self, spdx):
        m = re.search(r'#\[\s*(?:unsafe\s*\(\s*)?link_section\s*=\s*"license"\s*\)?\s*\][\s\S]{0,300}?b"([^"]*)"', self.code)
        if not m:
            if RS_PROGRAM_ATTRS.search(self.code):
                self.add(1, "error", "LIC001", "missing license section",
                         '#[unsafe(no_mangle)] #[unsafe(link_section = "license")] pub static LICENSE: [u8; 13] = *b"Dual MIT/GPL\\0";',
                         is_line=True)
            return
        raw = m.group(1)
        line = line_of(self.code, m.start())
        if not raw.endswith("\\0"):
            self.add(line, "error", "LIC005", "license byte string is not NUL-terminated",
                     'end it with \\0, e.g. *b"Dual MIT/GPL\\0"', is_line=True)
        lic = raw[:-2] if raw.endswith("\\0") else raw
        self.check_license_consistency(spdx, lic, line)
        self.check_gpl_helpers(lic, GPL_ONLY_HELPERS_RS, line)

    def check_memory(self):
        for m in ALLOC_RS.finditer(self.code):
            self.add(m.start(), "error", "MEM001", "heap allocation (alloc crate types) is not available in eBPF",
                     "use fixed-size arrays, a PerCpuArray scratch map, or RingBuf::reserve")
        for m in FLOAT_RS.finditer(self.code):
            self.add(m.start(), "error", "MEM003", "floating point is not supported in eBPF",
                     "use integer or fixed-point arithmetic")

    def check_stack(self):
        arr = re.compile(r"\blet\s+(?:mut\s+)?(\w+)\s*(?::\s*\[\s*(\w+)\s*;\s*([^\]]+)\])?\s*=\s*\[\s*(?:\d+(\w+)?|[^;\]]+)\s*;\s*([^\]]+)\]")
        for m in arr.finditer(self.code):
            ty = m.group(2) or m.group(4) or "u8"
            n = safe_eval_int(m.group(5))
            if n is None:
                continue
            size = n * RS_SCALAR_SIZES.get(ty, 1)
            if size > STACK_LIMIT:
                self.add(m.start(), "error", "MEM002", f"`{m.group(1)}` is {size} bytes; the eBPF stack is {STACK_LIMIT} bytes",
                         "use a PerCpuArray scratch map or RingBuf::reserve")
            elif size >= STACK_WARN:
                self.add(m.start(), "warning", "MEM002", f"`{m.group(1)}` uses {size} of the {STACK_LIMIT}-byte stack",
                         "consider a PerCpuArray scratch map")

    def check_loops(self):
        for m in re.finditer(r"\bloop\s*\{", self.code):
            before = self.code[max(0, m.start() - 200): m.start()]
            if re.search(r"panic_handler[^{}]*\{[^{}]*$", before) or re.search(r"->\s*!\s*\{\s*$", before):
                continue  # `loop {}` in the panic handler is expected
            self.add(m.start(), "warning", "LOOP001", "`loop` with no visible bound",
                     "loop over a constant range (`for i in 0..MAX`) or use bpf_loop")
        for m in re.finditer(r"\bfor\s+\w+\s+in\s+([\w.:()]+)\s*\.\.(=?)\s*([\w.:()]+)", self.code):
            if not is_constant_bound(m.group(3)) and safe_eval_int(m.group(3)) is None:
                self.add(m.start(), "warning", "LOOP002", f"loop bound `{m.group(3)}` is not a constant",
                         "clamp with `.min(MAX)` and loop to a const MAX")
        for m in re.finditer(r"\bwhile\s+(?!let\b)([^{]+)\{", self.code):
            self.add(m.start(), "warning", "LOOP002", f"while loop on `{m.group(1).strip()}` has no visible constant bound",
                     "use `for i in 0..MAX` with a const MAX")

    def check_ringbuf(self):
        res = list(re.finditer(r"\.reserve(::<[^>]+>)?\s*\(", self.code))
        if res and not re.search(r"\.(submit|discard)\s*\(", self.code):
            self.add(res[0].start(), "error", "RB001", "RingBuf reserve without submit() or discard()",
                     "call entry.submit(0) or entry.discard(0) on every path")

    def check_packets(self):
        if not re.search(r"#\[\s*(xdp|classifier)\b", self.code):
            return
        m = re.search(r"ctx\s*\.\s*data\s*\(\s*\)", self.code)
        if m and "data_end" not in self.code:
            self.add(m.start(), "error", "PKT001", "packet data is read without checking data_end",
                     "check `start + offset + size_of::<T>() > ctx.data_end()` before reading (see ptr_at in references/rust-aya.md)")

    def check_maps(self):
        for m in re.finditer(r"\b(HashMap|LruHashMap|PerCpuHashMap|Array|PerCpuArray|LpmTrie|Queue|Stack)\s*(::<[^>]*>)?\s*::\s*with_max_entries\s*\(\s*0\s*,", self.code):
            self.add(m.start(), "error", "MAP002", f"{m.group(1)} declared with max_entries 0", "give a real size")
        for m in re.finditer(r"RingBuf\s*::\s*with_byte_size\s*\(\s*([^,]+),", self.code):
            size = safe_eval_int(m.group(1))
            if size is not None and (size < 4096 or size & (size - 1)):
                self.add(m.start(), "error", "MAP003", f"RingBuf size {size} must be a power of two and a multiple of 4096",
                         "use e.g. 256 * 1024")

    def check_panics(self):
        for m in re.finditer(r"\.(unwrap|expect)\s*\(|\bpanic!\s*\(|\bunreachable!\s*\(", self.code):
            self.add(m.start(), "warning", "RS004", "panicking call in eBPF code",
                     "handle the error and return a value (e.g. `match ... { Ok(v) => v, Err(_) => return 0 }`)")


# --------------------------------------------------------------------------- driver

def is_bpf_rust(text: str) -> bool:
    return bool(re.search(r"\baya_ebpf\b|\baya_bpf\b", text))


def collect(paths):
    files = []
    for p in paths:
        if os.path.isfile(p):
            files.append(p)
            continue
        for root, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in (".git", "target", "build", "node_modules", ".output")]
            for n in names:
                fp = os.path.join(root, n)
                if n.endswith((".bpf.c", ".bpf.h")):
                    files.append(fp)
                elif n.endswith(".rs"):
                    try:
                        with open(fp, encoding="utf-8", errors="replace") as fh:
                            if is_bpf_rust(fh.read()):
                                files.append(fp)
                    except OSError:
                        pass
    return sorted(set(files))


def lint_file(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    if path.endswith(".rs"):
        return RustLinter(path, raw).run()
    return CLinter(path, raw).run()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Rule checks for eBPF C and Rust (Aya) sources.")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--min-level", choices=list(LEVELS), default="info")
    args = ap.parse_args(argv)

    files = collect(args.paths)
    if not files:
        print("ebpf_lint: no eBPF sources found (*.bpf.c, *.bpf.h, or Rust files using aya_ebpf)", file=sys.stderr)
        return 2
    findings = []
    for f in files:
        findings.extend(x for x in lint_file(f) if LEVELS[x.level] >= LEVELS[args.min_level])
    findings.sort(key=lambda x: (x.file, x.line, -LEVELS[x.level]))

    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: {f.level.upper()} [{f.rule}] {f.message}\n    fix: {f.fix}")
        counts = {lvl: sum(1 for f in findings if f.level == lvl) for lvl in LEVELS}
        print(f"\nebpf_lint: {len(files)} file(s), {counts['error']} error(s), "
              f"{counts['warning']} warning(s), {counts['info']} info")

    errors = any(f.level == "error" for f in findings)
    warnings = any(f.level == "warning" for f in findings)
    return 1 if errors or (args.strict and warnings) else 0


if __name__ == "__main__":
    sys.exit(main())
