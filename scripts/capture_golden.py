#!/usr/bin/env python3
"""Capture golden fixtures for the zoo.

STATUS: independent-implementation capture (canonical MT19937 + exact
libstdc++ downscaling, cross-checked against the Rust zoo in both directions).
The SCIENTIFIC capture — running a real pinned libbitcoin-explorer 3.2.0 build
inside a container with a faked clock — is documented in ci/capture_golden.sh.
Until that runs, fixtures produced here are marked provenance=independent.

Usage (from the repo root):
  python3 -I scripts/capture_golden.py <clock_seed>            # JSON summary to stdout
  python3 -I scripts/capture_golden.py <clock_seed> --write    # also write golden bin
"""
import hashlib
import importlib.util
import json
import pathlib
import sys

_SCRIPTS = pathlib.Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


replay = load('replay_bx_seed', str(_SCRIPTS / 'replay_bx_seed.py'))

CONTRACT_VERSION = (_SCRIPTS.parents[1] / 'contracts' / 'CONTRACT_VERSION').read_text()


def main() -> None:
    seed = int(sys.argv[1])
    write = '--write' in sys.argv
    raw = replay.bx_seed(seed, 32)
    try:
        import blake3 as _blake3
        summary = {
            "spec": "f1.mt_time.bx_3x",
            "contract_version": CONTRACT_VERSION,
            "clock_seed": seed,
            "raw_blake3": _blake3.blake3(raw).hexdigest(),
        }
    except ImportError:
        # blake3 not installed: fall back to sha256 (pip install blake3 preferred)
        summary = {
            "spec": "f1.mt_time.bx_3x",
            "contract_version": CONTRACT_VERSION,
            "clock_seed": seed,
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
        }
    if write:
        out = _SCRIPTS.parents[1] / 'contracts' / 'golden' / f'bx_seed_{seed}.bin'
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
        summary["golden_file"] = str(out.relative_to(out.parents[2]))
        summary["provenance"] = "independent-implementation (real-bx capture pending)"
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
