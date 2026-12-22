#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Generate vmlinux.h from the running kernel's BTF (or a given BTF file).
# Usage: gen_vmlinux.sh [output-path] [btf-file]
set -euo pipefail
out="${1:-vmlinux.h}"
btf="${2:-/sys/kernel/btf/vmlinux}"
if [ ! -r "$btf" ]; then
  echo "error: $btf not readable; this kernel has no BTF. Get a BTF file from BTFHub (github.com/aquasecurity/btfhub-archive) and pass it as the 2nd argument." >&2
  exit 1
fi
command -v bpftool >/dev/null || { echo "error: bpftool not found" >&2; exit 1; }
mkdir -p "$(dirname "$out")"
bpftool btf dump file "$btf" format c > "$out.tmp"
mv "$out.tmp" "$out"
echo "wrote $out ($(wc -l < "$out") lines) from $btf"
