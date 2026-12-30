#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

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

TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"
OUT_PATH="${ROOT}/benches/results.json"
OUT_V02_PATH="${ROOT}/benches/results_v02.json"

cargo build --release --offline --locked --bin pg-lock-lint --example bench_cli_sarif

if [ "$#" -gt 0 ]; then
  "${TARGET_DIR}/release/examples/bench_cli_sarif" \
    --bin "${TARGET_DIR}/release/pg-lock-lint" \
    "$@"
else
  "${TARGET_DIR}/release/examples/bench_cli_sarif" \
    --suite v01-check \
    --bin "${TARGET_DIR}/release/pg-lock-lint" \
    --out "${OUT_PATH}" \
    --runs 200 \
    --warmup 10

  "${TARGET_DIR}/release/examples/bench_cli_sarif" \
    --suite v02-scan \
    --bin "${TARGET_DIR}/release/pg-lock-lint" \
    --out "${OUT_V02_PATH}" \
    --runs 200 \
    --warmup 10
fi
