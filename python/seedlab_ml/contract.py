"""The contract: both languages read contracts/CONTRACT_VERSION at import and
skew is a HARD ERROR, not a warning."""

import pathlib

_CONTRACTS = pathlib.Path(__file__).resolve().parents[2] / "contracts"

with (_CONTRACTS / "CONTRACT_VERSION").open() as _f:
    CONTRACT_VERSION = _f.read().strip()


def _native_version() -> str | None:
    """CONTRACT_VERSION reported by the compiled extension, if it is built."""
    try:
        from seedlab import _native  # built by maturin into the seedlab package

        return getattr(_native, "CONTRACT_VERSION", None)
    except ImportError:
        return None


def check_contract(native_version: str | None = None) -> None:
    """Refuse to run on contract skew.

    Raises RuntimeError if the native extension was built against a different
    contracts/ revision. Called automatically at import; call again after any
    FFI call if you want belt-and-braces.
    """
    v = native_version if native_version is not None else _native_version()
    if v is not None and v != CONTRACT_VERSION:
        raise RuntimeError(
            f"CONTRACT SKEW: python expects {CONTRACT_VERSION!r}, "
            f"native extension was built for {v!r}. Rebuild with maturin."
        )


def golden_dir() -> pathlib.Path:
    return _CONTRACTS / "golden"
