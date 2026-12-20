# claude-ebpf-expert

An agent skill that acts as the **architect for eBPF work**: it classifies the task, checks the
environment, picks program types and attach points, designs maps and the user-space data path,
then writes, builds, verifies, tests and debugs the code in **C (libbpf + CO-RE)** or
**Rust (Aya or libbpf-rs)**.

## Install

```bash
git clone https://github.com/Akshay-N-Shaju/claude-ebpf-expert.git
cd claude-ebpf-expert
./install.sh            # symlinks skills/ebpf-architect into ~/.claude/skills/
```

## Layout

```
skills/ebpf-architect/
  SKILL.md        entry point: the architect workflow
  references/     deep dives, loaded only when a task needs them
  templates/      C and Rust starter projects
  scripts/        environment checks and helpers
  evals/          prompts used to test the skill
```

## Requirements for the generated code

eBPF runs on Linux. On macOS, develop inside a Linux VM (Lima, OrbStack, UTM) with kernel 5.15+
and BTF enabled (`/sys/kernel/btf/vmlinux`).

## License

MIT
