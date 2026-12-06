#!/usr/bin/env sh
# Copy the agentsec-* skills into ~/.claude/skills (personal) or ./.claude/skills (--project).
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dest="${HOME}/.claude/skills"
if [ "${1:-}" = "--project" ]; then dest="$(pwd)/.claude/skills"; fi
mkdir -p "$dest"
for dir in "$here"/skills/*/; do
  name=$(basename "$dir")
  mkdir -p "$dest/$name"
  cp -R "$dir". "$dest/$name/"
  echo "installed $name -> $dest/$name"
done
