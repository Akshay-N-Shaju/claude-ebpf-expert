#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Report whether this machine can build and run eBPF programs.
# Prints one line per check: OK / WARN / MISSING, then a summary.
set -u

ok()   { printf '  OK       %-22s %s\n' "$1" "$2"; }
warn() { printf '  WARN     %-22s %s\n' "$1" "$2"; WARNS=$((WARNS+1)); }
miss() { printf '  MISSING  %-22s %s\n' "$1" "$2"; MISSES=$((MISSES+1)); }
WARNS=0; MISSES=0

os="$(uname -s)"
echo "eBPF environment check ($(uname -srm))"

if [ "$os" != "Linux" ]; then
  miss "linux kernel" "$os cannot load eBPF. Build and run in a Linux VM (Lima: 'limactl start template://ubuntu-lts', OrbStack, Docker Desktop with a privileged container, UTM, WSL2)."
  for t in clang rustc cargo; do
    command -v "$t" >/dev/null 2>&1 && ok "$t (host)" "$($t --version 2>/dev/null | head -1)"
  done
  echo; echo "summary: not Linux, so write code here and build/test inside a Linux VM"
  exit 2
fi

# Kernel version
kv="$(uname -r)"; major="${kv%%.*}"; rest="${kv#*.}"; minor="${rest%%[.-]*}"
kver=$((major * 100 + minor))
if [ "$kver" -ge 515 ]; then ok "kernel" "$kv"
elif [ "$kver" -ge 508 ]; then warn "kernel" "$kv (ring buffer OK; no bpf_loop, kfuncs limited; 5.15+ recommended)"
elif [ "$kver" -ge 418 ]; then warn "kernel" "$kv (no ring buffer, no CO-RE-friendly BTF by default; use perf buffers)"
else miss "kernel" "$kv is too old for modern eBPF (need 4.18+, 5.15+ recommended)"; fi

# BTF
if [ -r /sys/kernel/btf/vmlinux ]; then ok "BTF" "/sys/kernel/btf/vmlinux"
else miss "BTF" "no /sys/kernel/btf/vmlinux: CO-RE needs BTF (CONFIG_DEBUG_INFO_BTF=y) or a BTFHub file"; fi

# Kernel config bits
cfg=""
for f in "/boot/config-$kv" /proc/config.gz; do [ -r "$f" ] && cfg="$f" && break; done
if [ -n "$cfg" ]; then
  rd() { if [ "${cfg##*.}" = "gz" ]; then zcat "$cfg"; else cat "$cfg"; fi; }
  for opt in CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_DEBUG_INFO_BTF CONFIG_BPF_LSM CONFIG_SCHED_CLASS_EXT; do
    val="$(rd | grep -E "^$opt=" | cut -d= -f2)"
    case "$opt:$val" in
      *:y) ok "$opt" "y" ;;
      CONFIG_BPF_LSM:*|CONFIG_SCHED_CLASS_EXT:*) warn "$opt" "${val:-not set} (needed only for LSM BPF / sched_ext)" ;;
      *) miss "$opt" "${val:-not set}" ;;
    esac
  done
else
  warn "kernel config" "not readable (/boot/config-$kv or /proc/config.gz)"
fi

if [ -r /sys/kernel/security/lsm ]; then
  lsm="$(cat /sys/kernel/security/lsm)"
  case ",$lsm," in *,bpf,*) ok "LSM list" "$lsm" ;; *) warn "LSM list" "$lsm (add 'bpf' via lsm= boot param for LSM BPF)" ;; esac
fi

jit="$(cat /proc/sys/net/core/bpf_jit_enable 2>/dev/null || echo '?')"
if [ "$jit" = "1" ]; then ok "JIT" "enabled"; else warn "JIT" "bpf_jit_enable=$jit"; fi
unpriv="$(cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || echo '?')"
ok "unprivileged_bpf" "disabled=$unpriv (loading needs CAP_BPF or root)"

# Tools
ver() { "$@" 2>/dev/null | head -1; }
if command -v clang >/dev/null 2>&1; then
  cv="$(clang --version | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
  if [ "${cv%%.*}" -ge 12 ] 2>/dev/null; then ok "clang" "$cv"; else warn "clang" "$cv (need 12+, 16+ recommended)"; fi
else miss "clang" "install clang/llvm (apt install clang llvm)"; fi
if command -v llvm-strip >/dev/null 2>&1; then ok "llvm-strip" "found"; else warn "llvm-strip" "not found (optional)"; fi
if command -v bpftool >/dev/null 2>&1; then ok "bpftool" "$(ver bpftool version)"; else miss "bpftool" "apt install linux-tools-\$(uname -r) or build from github.com/libbpf/bpftool"; fi
if pkg-config --exists libbpf 2>/dev/null; then ok "libbpf" "$(pkg-config --modversion libbpf)"
else warn "libbpf" "no system libbpf (fine if vendored as a submodule, or using Aya)"; fi
if command -v pahole >/dev/null 2>&1; then ok "pahole" "$(ver pahole --version)"; else warn "pahole" "not found (optional: inspect struct layouts)"; fi
if command -v bpftrace >/dev/null 2>&1; then ok "bpftrace" "$(ver bpftrace --version)"; else warn "bpftrace" "not found (optional: prototyping)"; fi
if command -v veristat >/dev/null 2>&1; then ok "veristat" "found"; else warn "veristat" "not found (optional: verifier stats)"; fi

# Rust
if command -v cargo >/dev/null 2>&1; then
  ok "cargo" "$(ver cargo --version)"
  if rustup toolchain list 2>/dev/null | grep -q nightly; then ok "rust nightly" "installed (needed to build Aya eBPF crates)"; else warn "rust nightly" "rustup toolchain install nightly --component rust-src"; fi
  if command -v bpf-linker >/dev/null 2>&1; then ok "bpf-linker" "found"; else warn "bpf-linker" "cargo binstall bpf-linker, or the release tarball (needed for Aya)"; fi
else
  warn "cargo" "not installed (only needed for Rust: curl https://sh.rustup.rs -sSf | sh)"
fi

# Privileges
if [ "$(id -u)" = "0" ]; then ok "privileges" "root"
elif command -v capsh >/dev/null 2>&1 && capsh --print | grep -qE 'cap_bpf|cap_sys_admin'; then ok "privileges" "has CAP_BPF/CAP_SYS_ADMIN"
else warn "privileges" "not root: load with sudo or grant CAP_BPF,CAP_PERFMON,CAP_NET_ADMIN"; fi

if mountpoint -q /sys/fs/bpf 2>/dev/null; then ok "bpffs" "/sys/fs/bpf mounted"; else warn "bpffs" "mount -t bpf bpf /sys/fs/bpf (needed for pinning)"; fi
if [ -d /sys/kernel/tracing/events ] || [ -d /sys/kernel/debug/tracing/events ]; then ok "tracefs" "available"; else warn "tracefs" "mount -t tracefs nodev /sys/kernel/tracing"; fi

echo
echo "summary: $MISSES missing, $WARNS warning(s)"
[ "$MISSES" -eq 0 ]
