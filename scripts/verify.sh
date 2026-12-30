#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$PATH"
export DOCS_RS=1

if [ -z "${LIBCLANG_PATH:-}" ]; then
  for d in /usr/lib/llvm-*/lib; do
    if [ -d "$d" ]; then
      export LIBCLANG_PATH="$d"
      break
    fi
  done
fi

if [ -z "${BINDGEN_EXTRA_CLANG_ARGS:-}" ] && ! command -v clang >/dev/null 2>&1 && command -v gcc >/dev/null 2>&1; then
  gcc_inc="$(gcc -print-file-name=include)"
  if [ -d "$gcc_inc" ]; then
    export BINDGEN_EXTRA_CLANG_ARGS="-I${gcc_inc}"
  fi
fi

cargo fmt --all -- --check
cargo clippy --all-targets --offline --locked -- -D warnings
cargo test --all-targets --offline --locked
