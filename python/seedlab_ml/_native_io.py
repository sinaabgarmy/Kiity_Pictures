"""Boundary A client: always Arrow IPC, never pickle, never row-JSON.

If the native extension is not built, this module still imports and the
docstring carries the failure loudly at call time.
"""

import json

import pyarrow as pa
import pyarrow.ipc as ipc


class NativeUnavailable(RuntimeError):
    pass


def _native():
    try:
        from seedlab import _native  # built by maturin: crates/ffi

        return _native
    except ImportError as e:  # pragma: no cover
        raise NativeUnavailable(
            "seedlab._native is not built. Run:\n"
            "  cd crates/ffi && maturin develop --release --features extension-module"
        ) from e


def replay(spec_id: str, env: dict, n: int = 1) -> pa.Table:
    """Replay `n` generation events through the Rust zoo. Arrow IPC in, Table out."""
    raw = _native().replay_arrow(spec_id, json.dumps(env), n)
    return ipc.open_stream(pa.py_buffer(raw)).read_all()
