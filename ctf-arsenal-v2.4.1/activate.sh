#!/usr/bin/env bash
# Source this file: source ./activate.sh
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "Questo file va caricato nella shell corrente: source ./activate.sh" >&2
  exit 2
fi
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -f "$ROOT_DIR/.venv/bin/activate" ]]; then
  echo "Virtualenv non trovato. Esegui prima ./setup.sh" >&2
  return 1
fi
source "$ROOT_DIR/.venv/bin/activate"
if command -v ruby >/dev/null 2>&1; then
  GEM_BIN="$(ruby -e 'require "rubygems"; print Gem.user_dir' 2>/dev/null)/bin"
  if [[ -d "$GEM_BIN" ]]; then PATH="$GEM_BIN:$PATH"; fi
fi
export PATH
printf 'CTF Arsenal venv attivato: %s\n' "$VIRTUAL_ENV"
