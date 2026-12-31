# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through
GitHub: **Security → Report a vulnerability** on this repository (private vulnerability reporting).

Useful reports include:
- a template or reference that produces unsafe eBPF code (for example privilege problems,
  world-writable pins, or dangerous helpers recommended without warning)
- a script in `skills/ebpf-architect/scripts/` that can be abused (for example via crafted input files)

We aim to acknowledge reports within 7 days and will tell you when a fix is published.

## Scope

This repository contains documentation, templates and helper scripts. Vulnerabilities in the
Linux kernel, libbpf or Aya themselves should go to those projects.
