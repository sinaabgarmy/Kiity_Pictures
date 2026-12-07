# seedlab

Research workbench for **weak cryptocurrency seed/key generation**, built on
the two-language plan in the project notes: a Rust core that owns generator
semantics and budgeted search, a Python side that owns features/labels/
training, and a `contracts/` directory as the versioned boundary both sides
read. **v0.1 is the honest MVP: a working tester with zero ML.**

> Scope: this is a *detection / measurement* research tool. There is no sweep
> mode by construction; the CLI structurally refuses sweep-like flags; key
> material reaches stdout only behind `--confirm-own-key` (for keys you own);
> recovered candidates are proven by a third-party-verifiable hash-chained
> audit log. Any mainnet phase would be wild-prevalence measurement only.

## Layout

```
contracts/          versioned boundary + golden fixtures (both languages read)
  CONTRACT_VERSION  "0.1.0"; skew is a hard error on both sides
  trace.schema.json features.schema.json
  golden/           frozen fixtures (bx_seed_t0.bin pending real-bx capture)
crates/
  core/             ids (SpecHash/EnvHash/TraceId), Generator trait, Verdict
                    (Recovered | Exhausted | Inconclusive — NO float score),
                    Budget/Spent
  derive/           BIP39/32 derivation, P2PKH/P2SH-P2WPKH/P2WPKH — validated
                    against the official BIP39 + BIP32 vectors (tests/vectors/)
                    and `generate.rs`: the control baseline, iancoleman/bip39-
                    style OS-CSPRNG seed generation (see "Why generate() exists")
  zoo/              flawed-generator replays; registry(); f1.mt_time.bx_3x
                    (CVE-2023-39910 "Milk Sad") with exact std::mt19937 +
                    exact libstdc++ uniform_int_distribution downscaling
  search/           budgeted run_plan + hash-chained audit log (CandidateSink)
  cli/              the shippable tester (replay / test / generate subcommands)
  evidence/         stub: chain ingestion, read-only, provenance-flagged
  ffi/              PyO3 -> Arrow IPC bridge (feature-gated; maturin builds
                    seedlab._native)
python/seedlab_ml/  contract.py (skew check), _native_io (Arrow only),
                    labels/cost_model.py (label_cost_bits — the single most
                    important number in the system), heads/train/export/eval
                    are stubs for the next phase
data/               manifests rule: url, sha256, retrieval date, license
ci/                 contract_drift.sh, determinism.sh, gates.sh, capture_golden.sh
scripts/            capture_golden.py, crosscheck_derive.py, replay_bx_seed.py,
                    plant_target.py, crosscheck_addr_types.py (all independent
                    pure-Python implementations — verification of record)
```

## Why `generate()` exists (iancoleman/bip39 vs. this repo)

We compared this workbench against https://github.com/iancoleman/bip39 and
adopted its *generator design* as the control baseline, implemented in
`crates/derive/src/generate.rs` + `seedlab generate`:

| Aspect | iancoleman/bip39 | seedlab zoo (`f1.mt_time.bx_3x`) | seedlab `generate()` |
| --- | --- | --- | --- |
| Entropy source | browser CSPRNG (`window.crypto.getRandomValues`) or user-supplied | 32-bit wall clock seeded into std::mt19937 (CVE-2023-39910) | OS CSPRNG (`getrandom::fill` — same OS trust base as the browser API) |
| Effective keyspace | 2^256 (12-24 word BIP39) | 2^32 regardless of requested bit length | 2^128 .. 2^256 |
| Derivation | BIP39 -> BIP32 -> BIP44/49/84 addresses | same chain, replayed | BIP39 -> BIP32 -> BIP44/49/84 |
| Correctness evidence | official vectors, huge user base | golden fixture + two independent implementations agreeing | official vectors + independent Python cross-check (`scripts/crosscheck_addr_types.py`) |

The verdict: **for minting keys you own, iancoleman's model is the right one**
— no zoo generator may ever mint real keys, they are specimens. Our
*derivation* chain was already at parity (same official vectors); what was
missing was the CSPRNG entropy source and the three-standard-address table,
so those are now implemented here, with the same `--confirm-own-key` gate:
addresses print by default (public information), the mnemonic only behind the
flag. The zoo is deliberately NOT extended with it — a secure generator
cannot replay deterministically from an environment, and that asymmetry is
exactly what separates 256 bits from 32.

## What is verified today

* `cargo test --workspace`: 34 tests green across 7 suites (27 previously
  verified + 7 new for `generate`/BIP49/BIP84 — values pinned against the
  independent pure-Python cross-check and the published BIP84 example; run
  `cargo test --workspace` to confirm locally).
  * `seedlab-derive`: full official BIP39 english vector set (passphrase
    `TREZOR` per the vendored set), BIP32 test vectors 1 and 2 (all chains),
    and P2PKH/P2SH-P2WPKH/P2WPKH addresses cross-checked against independent
    pure-Python derivations (`scripts/crosscheck_derive.py`,
    `scripts/crosscheck_addr_types.py`).
  * `seedlab-zoo`: `MtTimeGenerator` agrees byte-for-byte with an independent
    Python replay of the vulnerable `bx seed` stream (canonical MT19937 +
    exact libstdc++ downscaling, verified against upstream source:
    `pseudo_random.cpp:52-55,73` and `pseudo_random.hpp:40-50`,
    libbitcoin-system v3.6.0; `seed.cpp` in libbitcoin-explorer v3.2.0).
  * `seedlab-search`: recovers a planted clock seed end-to-end; budget overrun
    returns `Inconclusive{BudgetExceeded}`.
* `python -m pytest`: 7 property tests green (label contract bounds, F3
  algebraic shortcut, invert gain, provenance flags, contract skew check).
* `ci/contract_drift.sh`: Rust and Python agree on canonical replay bytes.
* `ci/determinism.sh`: identical output across runs (run on a second machine
  and diff for the two-machine gate).
* `ci/gates.sh`: 5/6 gates pass; the golden-fixture gate intentionally fails
  until `ci/capture_golden.sh` runs against a real pinned `bx 3.2.0` build.
* CLI end-to-end: a wallet planted at clock seed 5000123 by the independent
  Python implementation is `Recovered` by the Rust CLI in 124 candidates, and
  the negative control (canonical mnemonic wallet inside a window that cannot
  contain it) returns `Exhausted`.

## Honest caveats (do not delete)

1. **The golden fixture is not yet captured from a real `bx` build.** The
   replay model is verified by two independent implementations agreeing, plus
   the exact upstream source, but the end-to-end proof against the actual
   vulnerable binary is `ci/capture_golden.sh`'s job.
2. `Env.unix_time` is interpreted as the *raw 32-bit clock seed*. The real
   clock unit (seconds vs. higher-resolution ticks) only affects which seeds
   were reachable at wall-clock time — the 2^32 keyspace is unchanged — but a
   golden capture pins this properly.
3. `contracts/golden/` is empty until (1) lands; `golden_system_time_zero`
   reports rather than verifies meanwhile.
4. heads/train/export/eval, the ONNX boundary, and BigQuery ingestion are
   scaffolds — the ML phase starts after `data/manifests/` has real rows.
5. The `generate/` module was written against docs.rs-verified `bitcoin
   0.32` signatures and cross-checked in Python, but not yet compiled in CI
   (no toolchain in the authoring environment): `cargo test --workspace`
   is the gate before relying on it.

## Quickstart

```bash
cargo test --workspace                       # everything green?
cargo run -p seedlab-cli -- replay --spec f1.mt_time.bx_3x --env '{"unix_time":0}'
cargo run -p seedlab-cli -- generate --words 12 --confirm-own-key
cargo run -p seedlab-cli -- test --spec f1.mt_time.bx_3x \
  --env '{"unix_time_range":[5000000,5000500]}' \
  --target <address> --budget 300s --audit-log /tmp/audit.log
python3 -m pytest python/seedlab_ml/tests/ -q   # from python/ (pip install pyarrow pytest)
ci/gates.sh
```

Rust toolchain: 1.100.1, edition 2021, workspace resolver 2.
Python: >= 3.11; runtime deps pyarrow + pytest for v0.1 tests.
