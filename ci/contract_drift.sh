#!/usr/bin/env bash
# ci/contract_drift.sh — regenerate golden Arrow fixtures from both sides and diff.
# Skew is a hard error, not a warning.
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

GOLDEN="$ROOT/contracts/golden"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "== 1. Rust side: canonical replay hash =="
cargo run -q -p seedlab-cli -- replay --spec f1.mt_time.bx_3x --env '{"unix_time":0}' --n 1 \
  | tee "$TMP/rust_replay.json"
RUST_RAW_HASH=$(python3 -c "import json,sys; print(json.load(open('$TMP/rust_replay.json'))['raw_blake3'])")

echo "== 2. Python side: independent replay of the same event =="
python3 -I "$ROOT/scripts/capture_golden.py" 0 \
  | tee "$TMP/py_replay.json"
PY_RAW_HASH=$(python3 -c "import json,sys; print(json.load(open('$TMP/py_replay.json'))['raw_blake3'])")

echo "== 3. Diff =="
if [ "$RUST_RAW_HASH" != "$PY_RAW_HASH" ]; then
  echo "CONTRACT DRIFT: rust=$RUST_RAW_HASH python=$PY_RAW_HASH"
  exit 1
fi

echo "== 4. Contract version consistency =="
RUST_V=$(cargo run -q -p seedlab-cli -- replay --spec f1.mt_time.bx_3x --env '{"unix_time":0}' 2>/dev/null | true)
PY_V=$(python3 -c "import sys; sys.path.insert(0,'$ROOT/python'); import seedlab_ml; print(seedlab_ml.CONTRACT_VERSION)")
RUST_V_CONST=$(grep -oE '^[0-9]+\.[0-9]+\.[0-9]+$' "$ROOT/contracts/CONTRACT_VERSION")
[ "$PY_V" = "$RUST_V_CONST" ] || { echo "CONTRACT VERSION SKEW: $PY_V vs $RUST_V_CONST"; exit 1; }

echo "contract_drift: OK (rust and python agree on canonical replay bytes)"
