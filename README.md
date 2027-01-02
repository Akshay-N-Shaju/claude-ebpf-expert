# claude-ebpf-expert

[![CI](https://github.com/Akshay-N-Shaju/claude-ebpf-expert/actions/workflows/ci.yml/badge.svg)](https://github.com/Akshay-N-Shaju/claude-ebpf-expert/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

An agent skill that acts as the **architect for eBPF work**. It classifies the task, checks the
environment, picks program types and attach points, designs maps and the user-space data path,
then writes, lints, builds, verifies, tests and debugs the code in **C (libbpf + CO-RE)** or
**Rust (Aya or libbpf-rs)**.

## What it does

- **Designs first**: hook choice (fentry vs kprobe, tracepoint vs tp_btf, XDP vs TC, LSM for
  enforcement), map layout, event vs aggregate data paths, minimum kernel version.
- **Follows eBPF rules and enforces them**: `ebpf_lint.py` checks every kernel-side source for
  license sections and SPDX headers, GPL-only helpers, heap use, stack size, floats, libc calls,
  loop bounds, NULL checks, ring buffer submit/discard, packet bounds, map definitions, section
  names, CO-RE reads and Aya crate attributes. It prints each problem as a warning or error with
  a rule ID and a fix.
- **Explains verifier errors**: `explain_verifier_log.py` maps verifier and libbpf messages to
  causes and fixes, and points at the source line.
- **Starts from working templates**: C tracer and XDP firewall, and an Aya XDP firewall. CI
  builds each one and loads it on a real kernel.

## Install

```bash
git clone https://github.com/Akshay-N-Shaju/claude-ebpf-expert.git
cd claude-ebpf-expert
./install.sh            # symlinks skills/ebpf-architect into ~/.claude/skills/
```

The skill then triggers for any eBPF task. Ask for it directly ("use the ebpf-architect skill")
if needed.

## Use the tools on their own

```bash
python3 skills/ebpf-architect/scripts/ebpf_lint.py path/to/project --strict
python3 skills/ebpf-architect/scripts/explain_verifier_log.py verifier.log
bash    skills/ebpf-architect/scripts/check_env.sh
```

Example lint output:
```
prog.bpf.c:36: ERROR [NUL001] `v` from a map or storage lookup is used before a NULL check
    fix: add `if (!v) return 0;` right after the call
prog.bpf.c:37: WARNING [LOOP002] loop bound `n` is not a constant
    fix: clamp it first (`if (n > MAX) n = MAX;`) and loop to MAX, or use bpf_loop()/bpf_for()
```
All rules are described in [references/rules.md](skills/ebpf-architect/references/rules.md).

## Layout

```
skills/ebpf-architect/
  SKILL.md        entry point: the architect workflow
  references/     program types, maps, helpers/kfuncs, kernel compat, C, Aya, libbpf-rs,
                  verifier, debugging, testing, performance, security, rules
  templates/      c/tracer, c/xdp, rust-aya
  scripts/        ebpf_lint.py, explain_verifier_log.py, check_env.sh, gen_vmlinux.sh
  evals/          task evals and trigger queries
tests/            linter and explainer tests with fixtures
```

## Requirements for the generated code

eBPF runs on Linux. On macOS, develop in a Linux VM (Lima, OrbStack, Docker Desktop, UTM) with kernel 5.15+
and BTF enabled (`/sys/kernel/btf/vmlinux`). See
[references/testing.md](skills/ebpf-architect/references/testing.md).

## Contributing

Contributions are welcome: new lint rules, false-positive fixes, corrected kernel facts,
templates and evals. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the branching strategy and PR
steps. All changes go through a pull request approved by a moderator. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md), and report security issues as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
