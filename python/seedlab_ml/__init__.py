"""seedlab_ml — the Python side of seedlab.

Ownership split (see the plan):
* Rust owns generator semantics (keyspace_bits_forward, invert_gain_bits).
* Python owns the hardware cost model, labels, features, training heads.
* The join key is (spec_hash, env_hash, window), NEVER a row index.
"""

__version__ = "0.1.0"

from seedlab_ml.contract import CONTRACT_VERSION, check_contract  # noqa: F401

check_contract()
