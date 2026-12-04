//! `Verdict` — the output type of every search. There is deliberately **no
//! `Score(f32)` variant**: a soft score is not a verdict. Adding a variant
//! must be a breaking change that forces a conversation.

use serde::{Deserialize, Serialize};

/// Cryptographic proof that the recovered hypothesis is correct (e.g. the
/// re-derived address matches the target, plus the winning candidate).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SearchProof {
    /// The winning candidate (e.g. the unix time that reproduces the key).
    pub candidate: String,
    /// Independent check, e.g. derived address hex for the candidate.
    pub check: String,
    /// BLAKE3 of the re-derived raw material, so a third party can re-verify.
    pub raw_blake3: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Verdict {
    Recovered {
        hypothesis: crate::ids::HypothesisId,
        proof: SearchProof,
    },
    Exhausted {
        hypothesis: crate::ids::HypothesisId,
        spaces_visited: u64,
    },
    Inconclusive {
        reason: InconclusiveReason,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[non_exhaustive]
pub enum InconclusiveReason {
    BudgetExceeded,
    Ambiguous,
    Unsupported,
    EnvironmentUnavailable,
}

impl Verdict {
    /// Machine-readable tag for logs / JSON output.
    pub fn tag(&self) -> &'static str {
        match self {
            Verdict::Recovered { .. } => "recovered",
            Verdict::Exhausted { .. } => "exhausted",
            Verdict::Inconclusive { .. } => "inconclusive",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_tags() {
        let r = Verdict::Inconclusive { reason: InconclusiveReason::BudgetExceeded };
        assert_eq!(r.tag(), "inconclusive");
        let e = Verdict::Exhausted {
            hypothesis: crate::ids::HypothesisId(1),
            spaces_visited: 42,
        };
        assert_eq!(e.tag(), "exhausted");
    }
}
