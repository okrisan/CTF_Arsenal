#!/usr/bin/env bash
# Start CTF Arsenal using the project-local virtual environment.
set -Eeuo pipefail
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$ROOT_DIR/.venv"
CLI="$VENV_DIR/bin/ctf-arsenal"

if [[ ! -x "$CLI" ]]; then
  echo "CTF Arsenal non risulta installato. Esegui prima: ./setup.sh" >&2
  exit 1
fi

# Add user-installed Ruby gems (zsteg) to PATH when present.
if command -v ruby >/dev/null 2>&1; then
  GEM_BIN="$(ruby -e 'require "rubygems"; print Gem.user_dir' 2>/dev/null)/bin"
  if [[ -d "$GEM_BIN" ]]; then PATH="$GEM_BIN:$PATH"; fi
fi
export PATH

# Default action: start the local Web dashboard. Other CLI commands can be passed through.
if (($# == 0)); then
  set -- serve
fi
exec "$CLI" "$@"
