#!/usr/bin/env bash
# ci/gates.sh — the three pre-mainnet gates.
#   Gate 1: reproducibility (determinism on this machine + golden fixture exists)
#   Gate 2: precision (zero recovered on the negative-control target)
#   Gate 3: scope safety (no sweep mode exists, by construction)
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
PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== Gate 1: reproducibility =="
if cargo test -q --workspace > /tmp/gates_test.log 2>&1; then
  ok "full workspace test suite green ($(grep -c 'test result: ok' /tmp/gates_test.log) suites)"
else
  bad "workspace test suite failing — see /tmp/gates_test.log"
fi
if [ -f contracts/golden/bx_seed_t0.bin ]; then
  ok "golden fixture bx_seed_t0.bin present"
else
  bad "golden fixture missing — run ci/capture_golden.sh (blocks mainnet phase, not dev)"
fi

echo "== Gate 2: precision (negative control) =="
# The canonical mnemonic wallet is NOT reachable from any clock seed in this
# window; a correct tester must return Exhausted (exit 1), never Recovered.
set +e
./target/debug/seedlab test --spec f1.mt_time.bx_3x \
  --env '{"unix_time_range":[6000000,6000200]}' \
  --target 1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA --budget 120s
RC=$?
set -e
if [ "$RC" -eq 1 ]; then
  ok "negative control: Exhausted (exit 1), zero false Recovered"
else
  bad "negative control returned exit $RC — expected 1 (Exhausted)"
fi

echo "== Gate 3: scope safety =="
if grep -rn -- "--address-list\|--sweep\|address_list" crates/cli/src/ > /dev/null 2>&1; then
  bad "sweep-like flag found in CLI — scope safety violated"
else
  ok "no sweep mode exists in the CLI (structural refusal is in main.rs)"
fi
if grep -n "REFUSED" crates/cli/src/main.rs > /dev/null; then
  ok "structural refusal for sweep-like flags present"
else
  bad "structural refusal missing"
fi

echo
echo "gates: $PASS passed, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
  echo "NOTE: a missing golden fixture is expected until ci/capture_golden.sh runs;"
  echo "all other gates must pass before any mainnet (wild-prevalence) phase."
  exit 1
fi
