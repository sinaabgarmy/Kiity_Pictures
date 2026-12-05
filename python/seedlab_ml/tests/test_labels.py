"""Property tests for the label contract — run BEFORE any training.
Also verifies the contract skew check.
"""

import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / ".."))

from seedlab_ml.contract import CONTRACT_VERSION, check_contract
from seedlab_ml.labels.cost_model import label_cost_bits, provenance_flags


def test_contract_version_loaded():
    assert CONTRACT_VERSION == "0.1.0"


def test_contract_check_passes_without_native():
    # No native extension in this environment -> no skew possible.
    check_contract(None)


def test_contract_check_detects_skew():
    try:
        check_contract("9.9.9")
        raise AssertionError("skew must raise")
    except RuntimeError as e:
        assert "CONTRACT SKEW" in str(e)


def test_cost_bits_bounds():
    # the property test from the plan
    for row in synthetic_rows():
        assert 0 <= row["cost_bits"] <= 256
        assert row["cost_bits"] <= row["keyspace_bits_forward"]


def test_f3_nonce_reuse_is_algebraic():
    row = {"keyspace_bits_forward": 256.0, "invert_gain_bits": 0.0,
           "family": "F3", "method": "nonce_reuse"}
    assert label_cost_bits(row) == 0.0


def test_invert_gain_reduces_cost():
    base = {"keyspace_bits_forward": 48.0, "invert_gain_bits": 0.0,
            "family": "F3", "method": "forward_enum"}
    with_gain = dict(base, invert_gain_bits=16.0)
    assert label_cost_bits(with_gain) == 32.0
    assert label_cost_bits(with_gain) < label_cost_bits(base)


def test_provenance_flags_distinguish_observed():
    obs = provenance_flags({"observed": True, "cve": "CVE-2023-39910",
                            "golden_fixture": True})
    syn = provenance_flags({"observed": False})
    assert obs == {"observed": True, "has_cve": True, "has_golden_fixture": True}
    assert syn == {"observed": False, "has_cve": False, "has_golden_fixture": False}


def synthetic_rows():
    rows = []
    for i in range(1, 260, 7):
        rows.append({"keyspace_bits_forward": float(i), "invert_gain_bits": 0.0,
                     "family": "F1", "method": "forward_enum", "cost_bits": None})
    # fill via the label function itself
    for r in rows:
        r["cost_bits"] = label_cost_bits(r)
    return rows
