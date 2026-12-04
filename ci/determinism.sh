#!/usr/bin/env bash
# ci/determinism.sh — Gate 1: replay must be byte-identical across runs.
# (Two-machine comparison: run this on both machines and diff the outputs.)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# Bootstrap the Rust toolchain (honors ambient env, falls back to the sandbox
# toolchain and ~/.cargo).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if ! command -v cargo >/dev/null 2>&1; then
  for C in "$ROOT/../../.toolchain/cargo" "$HOME/.cargo"; do
    if [ -x "$C/bin/cargo" ]; then
      export RUSTUP_HOME="${RUSTUP_HOME:-$(dirname "$C")/rustup}"
      export CARGO_HOME="$C"
      export PATH="$C/bin:$PATH"
      break
    fi
  done
fi
cd "$ROOT"

OUT="${1:-/tmp/seedlab_determinism.txt}"

cargo build -q -p seedlab-cli

{
  for seed in 0 1 42 5489 1337000000 2147483647 4294967295; do
    ./target/debug/seedlab replay --spec f1.mt_time.bx_3x \
      --env "{\"unix_time\":$seed}" --n 3
  done
} > "$OUT"

echo "determinism: canonical replay written to $OUT"
echo "  run this on a second machine and: diff <first> <second>"
echo "  exit criterion: 100% byte-identical (sha256sum $OUT on both)"
