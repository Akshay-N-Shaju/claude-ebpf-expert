# C templates (libbpf + CO-RE + skeletons)

- `tracer/`: traces every exec (tracepoint, ring buffer, per-CPU drop counter, `const volatile` filter)
- `xdp/`: XDP firewall (VLAN-aware IPv4 parsing, LPM-trie CIDR deny list, LRU per-CPU stats)

Build and run on Linux (or in a Linux VM):

```bash
cd tracer && make && sudo ./tracer -u 1000
cd xdp && make && sudo ./xdp_fw -i eth0 -d 203.0.113.0/24      # add -s on veth / in VMs
make lint        # runs the rule checker with --strict
```

To start a new project, copy one directory, rename `APP` in the Makefile, and rename the files
to match (`<app>.bpf.c`, `<app>.c`, `<app>.h`). The skeleton struct is then `<app>_bpf`.
When the directory is copied outside this skill, set `EBPF_LINT=/path/to/ebpf_lint.py`.
