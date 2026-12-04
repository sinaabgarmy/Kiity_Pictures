//! seedlab-core: dependency sink, no I/O.
//!
//! Owns the identity types, the `Generator` trait, `Verdict` (no float score —
//! adding a variant must be a breaking change) and `Budget`.

pub mod budget;
pub mod ids;
pub mod traits;
pub mod verdict;

pub use budget::{Budget, Spent};
pub use ids::{EnvHash, HypothesisId, SpecHash, TraceId};
pub use traits::{Env, Generator, ReplayError, Spec, Trace, Window};
pub use verdict::{InconclusiveReason, SearchProof, Verdict};

pub const CONTRACT_VERSION: &str = include_str!("../../../contracts/CONTRACT_VERSION");

/// BLAKE3 over `raw || spec || env || window` — the join key everywhere.
pub fn trace_id(raw: &[u8], spec: &SpecHash, env: &EnvHash, window: &[u8]) -> TraceId {
    let mut h = blake3::Hasher::new();
    h.update(raw);
    h.update(spec.0.as_slice());
    h.update(env.0.as_slice());
    h.update(window);
    TraceId(*h.finalize().as_bytes())
}
