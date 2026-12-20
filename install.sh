#!/usr/bin/env bash
# Symlink the skill into the user's Claude skills directory.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)/skills/ebpf-architect"
dest="${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills}"
mkdir -p "$dest"
if [ -e "$dest/ebpf-architect" ] && [ ! -L "$dest/ebpf-architect" ]; then
  echo "error: $dest/ebpf-architect exists and is not a symlink; move it first" >&2
  exit 1
fi
ln -sfn "$src" "$dest/ebpf-architect"
echo "installed: $dest/ebpf-architect -> $src"
