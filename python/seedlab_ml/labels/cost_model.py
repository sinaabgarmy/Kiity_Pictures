"""Boundary C — the label contract, Python-only, fed by Rust numbers.

`label_cost_bits` is the single most important number in the system: everything
from "days to crack" to the evaluation metric depends on it. Property-test it
BEFORE training anything (tests/test_labels.py).
"""

# Cost model knobs, filled from a measured HwProfile (measure, do not trust
# third-party throughput figures; they are sanity anchors only).
HW_PROFILE = {
    # reference: one consumer GPU, seeded-candidate throughput for BIP39
    # derivation (PBKDF2-HMAC-SHA512 x2048 + secp256k1 point mul), candidates/s
    "cpu_candidates_per_s": 1_000.0,
    "gpu_candidates_per_s": 100_000.0,
}


def label_cost_bits(row: dict) -> float:
    """The TRUE unknown-keyspace size in bits, after all search advantages.

    Rust supplies generator semantics; this function supplies the crack method.
    """
    base = row["keyspace_bits_forward"]      # from Generator::keyspace_bits()
    gain = row["invert_gain_bits"]           # from Generator::invert_gain_bits()
    effective = max(base - gain, 0.0)
    if row.get("family") == "F3" and row.get("method") == "nonce_reuse":
        effective = 0.0                       # algebraic, not enumerative
    return effective


def label_wall_time_seconds(row: dict, hw: dict | None = None) -> float:
    """Days-to-crack equivalent, in seconds, on the reference hardware."""
    hw = hw or HW_PROFILE
    bits = label_cost_bits(row)
    rate = hw["gpu_candidates_per_s"] if bits > 0 else 0.0
    if rate <= 0.0 or bits <= 0.0:
        return 0.0
    return (2.0**bits) / rate


def provenance_flags(row: dict) -> dict:
    """Reviewer-facing provenance: observed vs synthesized never mixes in one split."""
    return {
        "observed": bool(row.get("observed", False)),
        "has_cve": bool(row.get("cve")),
        "has_golden_fixture": bool(row.get("golden_fixture", False)),
    }
