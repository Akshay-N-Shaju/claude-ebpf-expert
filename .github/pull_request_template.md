## What does this change?

<!-- One or two sentences. Link the issue: "Fixes #123". -->

## Type of change

- [ ] Bug fix / lint false positive
- [ ] New or changed lint rule
- [ ] Reference docs
- [ ] Template (C / Rust)
- [ ] Skill workflow (`SKILL.md`) or evals
- [ ] CI / tooling

## How was it tested?

<!-- Commands you ran and their results. For templates: kernel version and distro where you built and loaded it. -->

- [ ] `python3 -m unittest discover -v tests`
- [ ] `python3 skills/ebpf-architect/scripts/ebpf_lint.py skills/ebpf-architect/templates --strict`
- [ ] Built and loaded on Linux (kernel: `____`)

## Checklist

- [ ] The branch is named `<type>/<short-description>` and is based on the latest `main`
- [ ] Commits are small and focused, with imperative messages
- [ ] New lint rules have a fixture, a test, and an entry in `references/rules.md`
- [ ] Kernel-version claims are checked and sourced where not obvious
- [ ] New source files have an SPDX header
- [ ] Docs updated (README / references) if behaviour changed
