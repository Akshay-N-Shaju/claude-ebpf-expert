# Testing eBPF programs

## A Linux VM on macOS (or any non-Linux host)

**Lima** (free; works on Apple Silicon and Intel):
```bash
brew install lima
limactl start --name ebpf --cpus 4 --memory 8 template://ubuntu-lts
limactl shell ebpf
# inside the VM:
sudo apt update && sudo apt install -y clang llvm libbpf-dev libelf-dev zlib1g-dev make pkg-config \
     linux-tools-$(uname -r) linux-tools-common bpftrace build-essential git
curl https://sh.rustup.rs -sSf | sh -s -- -y && . ~/.cargo/env
rustup toolchain install nightly --component rust-src
curl -sSfL https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-$(uname -m)-unknown-linux-musl.tar.zst \
  | tar --zstd -xpf - -C ~/.cargo/bin          # prebuilt bpf-linker
```
Lima mounts your home directory read-only by default. Make the project directory writable
(`--mount-writable` or `mounts: [{location: "~/Documents/GitHub", writable: true}]` in the YAML) so
you edit on macOS and build in the VM. On Apple Silicon the VM is arm64: use `__TARGET_ARCH_arm64`
and generate vmlinux.h inside the VM.

**OrbStack**: `orb create ubuntu ebpf`, then `orb -m ebpf`. Fast. Your Mac files are under `/Users/...`.

**Docker Desktop** (if you already have it, this needs nothing else): it runs a Linux VM, and a
privileged container can load eBPF programs into that VM's kernel.
```bash
docker run --rm -it --privileged --pid=host \
  -v /sys/fs/bpf:/sys/fs/bpf -v /sys/kernel/debug:/sys/kernel/debug \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v "$PWD":/src -w /src ubuntu:24.04 bash
# inside the container:
apt update && apt install -y clang llvm libbpf-dev libelf-dev zlib1g-dev make pkg-config curl
ls /sys/kernel/btf/vmlinux        # check BTF before relying on CO-RE
```
Things to know:
- The kernel is Docker Desktop's own VM kernel. You cannot pick its version or config, so check
  it with `uname -r` and `bash scripts/check_env.sh` inside the container.
- There is no `linux-tools-$(uname -r)` package for that kernel. Use a static bpftool from
  github.com/libbpf/bpftool/releases.
- Tracing programs see processes in the Docker VM (your containers), not macOS processes.
- For XDP on container interfaces (veth), use generic/SKB mode (`-s` in the templates).

**Specific kernels**: use `virtme-ng` (`vng -r v6.6 -- ./run_tests.sh`) to boot any kernel in
seconds, or `vmtest` (github.com/danobi/vmtest) for CI across many kernel versions.

## Unit tests: BPF_PROG_TEST_RUN
Runs a program on a supplied input without attaching it. Supported for XDP, TC (sched_cls),
socket filters, flow_dissector, raw_tp, tracing (fentry/fexit, limited), syscall and struct_ops.

C (libbpf):
```c
char pkt[64] = { /* eth + ip + udp bytes */ };
LIBBPF_OPTS(bpf_test_run_opts, opts,
	.data_in = pkt, .data_size_in = sizeof(pkt),
	.repeat = 1);
int err = bpf_prog_test_run_opts(bpf_program__fd(skel->progs.xdp_drop_udp), &opts);
assert(!err && opts.retval == XDP_DROP);
```
For Aya, call the bpf(2) syscall with `BPF_PROG_TEST_RUN` through `libc` using the program fd
(`prog.fd()`), or test XDP/TC logic against a veth pair (below).
A `SEC("syscall")` program (5.14+) can be run with test_run to exercise map logic directly.

## Integration tests
- **Networking**: make a veth pair in a network namespace, attach to one end, send traffic
  with `ping`, `nc` or scapy, and check maps or the return path:
  ```bash
  ip netns add t && ip link add v0 type veth peer name v1 && ip link set v1 netns t
  ip addr add 10.0.0.1/24 dev v0 && ip link set v0 up
  ip -n t addr add 10.0.0.2/24 dev v1 && ip -n t link set v1 up
  ./loader --iface v0 &
  ip netns exec t ping -c3 10.0.0.1
  ```
  Use SKB (generic) mode for XDP on veth if native is not supported.
- **Tracing**: trigger the event yourself (run `touch`/`rm`, exec a known binary, open a file)
  and check that the event arrives with the expected fields. Filter by your own test PID.
- **LSM**: run the denied action in a test and check for `EPERM`. Run it in a throwaway VM, since
  a bad LSM policy can lock you out.

## Verifier regression checks
```bash
veristat build/*.bpf.o                           # insns processed, states, per program
veristat -C baseline.csv new.csv                 # compare two builds
```
Track processed instruction counts in CI. A jump toward 1M means a future change will break loading.

## Lint in CI
```bash
python3 skills/ebpf-architect/scripts/ebpf_lint.py src/ --strict
```

## CI layout (GitHub Actions)
1. Lint (`ebpf_lint.py --strict`) and build on `ubuntu-latest` (it has BTF and clang).
2. Load and run tests with `sudo` on the runner kernel.
3. Matrix across kernels with vmtest or virtme-ng for the supported range (e.g. 5.15, 6.1, 6.6, 6.12).
4. Run `veristat` and fail on a big regression in processed instructions.
