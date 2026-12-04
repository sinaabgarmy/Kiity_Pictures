//! seedlab-search: budgeted enumeration. Every candidate goes through a
//! `CandidateSink` — the accountability point that makes "no key material to
//! stdout" structural, not aspirational.

use seedlab_core::traits::{Env, Generator, Window};
use seedlab_core::{Budget, HypothesisId, InconclusiveReason, SearchProof, Spent, Verdict};
use std::time::Instant;

/// The plan vocabulary. Stable indices — hypothesis ids are join keys.
pub mod hypotheses {
    pub const CLOCK_SEED_ENUMERATION: u16 = 0;
    pub const DEVICE_SEED_ENUMERATION: u16 = 1;
    pub const INVERT_EXPANSION: u16 = 2;
}

/// What to search and how to verify a hit.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Plan {
    pub spec_id: String,
    /// Inclusive candidate range (e.g. unix_time / clock-seed range).
    pub start: u64,
    pub end: u64,
    /// Derivation path applied after the generator (BIP39 seed → xprv).
    pub path: String,
    pub passphrase: String,
    /// Mainnet P2PKH address a recovered candidate must reproduce.
    pub target_address: String,
}

/// Where every candidate is recorded. The CLI's sink writes a hash-chained
/// audit log and prints nothing; a test sink collects into a Vec.
pub trait CandidateSink {
    fn candidate(&mut self, value: u64, note: &str);
    fn progress(&mut self, visited: u64);
}

/// Collecting sink for tests.
#[derive(Default)]
pub struct VecSink {
    pub candidates: Vec<(u64, String)>,
    pub visited: u64,
}

impl CandidateSink for VecSink {
    fn candidate(&mut self, value: u64, note: &str) {
        self.candidates.push((value, note.to_string()));
    }
    fn progress(&mut self, visited: u64) {
        self.visited = visited;
    }
}

/// Hash-chained audit log: line i contains blake3(line_{i-1}), so a third
/// party can verify nothing was removed or reordered.
pub struct AuditLog {
    file: std::fs::File,
    prev_hash: String,
    count: u64,
}

impl AuditLog {
    pub fn open(path: &std::path::Path) -> Result<Self, std::io::Error> {
        Ok(Self {
            file: std::fs::File::create(path)?,
            prev_hash: String::new(),
            count: 0,
        })
    }

    pub fn append(&mut self, event: &str, detail: &serde_json::Value) {
        let line = serde_json::json!({
            "i": self.count,
            "prev": self.prev_hash,
            "event": event,
            "detail": detail,
        });
        let line = line.to_string();
        self.prev_hash = blake3::hash(line.as_bytes()).to_hex().to_string();
        self.count += 1;
        use std::io::Write;
        let _ = writeln!(self.file, "{line}");
    }
}

impl CandidateSink for AuditLog {
    fn candidate(&mut self, value: u64, note: &str) {
        self.append("candidate_hit", &serde_json::json!({ "value": value, "note": note }));
    }
    fn progress(&mut self, visited: u64) {
        self.append("progress", &serde_json::json!({ "visited": visited }));
    }
}

/// Run a plan under a budget. Returns the verdict and what was spent.
/// NOTE: on success, the winning raw entropy is returned in the proof hash
/// only — the private key / mnemonic never leaves the search unless the CLI
/// is invoked with `--confirm-own-key` (see seedlab-cli).
pub fn run_plan(
    g: &dyn Generator,
    plan: &Plan,
    budget: &Budget,
    sink: &mut dyn CandidateSink,
) -> (Verdict, Spent) {
    let started = Instant::now();
    let mut spent = Spent::default();

    for seed in plan.start..=plan.end {
        spent.add_candidates(1);
        spent.wall = started.elapsed();
        if budget.exhausted(&spent) {
            sink.progress(spent.candidates);
            return (
                Verdict::Inconclusive { reason: InconclusiveReason::BudgetExceeded },
                spent,
            );
        }

        let env = Env { unix_time: Some(seed), ..Env::default() };
        let traces = match g.replay(&env, Window::Instant) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let entropy = &traces[0].raw;

        let Some(mnemonic) = seedlab_derive::mnemonic_from_entropy(entropy) else {
            continue;
        };
        let Ok((_, address)) = seedlab_derive::mnemonic_to_address(
            &mnemonic,
            &plan.passphrase,
            &plan.path,
        ) else {
            continue;
        };

        if address == plan.target_address {
            sink.candidate(seed, &format!("address match {address}"));
            let proof = SearchProof {
                candidate: seed.to_string(),
                check: address,
                raw_blake3: blake3::hash(entropy).to_hex().to_string(),
            };
            return (
                Verdict::Recovered {
                    hypothesis: HypothesisId(hypotheses::CLOCK_SEED_ENUMERATION),
                    proof,
                },
                spent,
            );
        }
    }

    sink.progress(spent.candidates);
    (
        Verdict::Exhausted { hypothesis: HypothesisId(hypotheses::CLOCK_SEED_ENUMERATION), spaces_visited: spent.candidates },
        spent,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use seedlab_core::Budget;
    use std::time::Duration;

    /// Plant a known wallet at clock seed 5_000_123 (via the same replay the
    /// search uses — validating search mechanics end to end), then recover it.
    #[test]
    fn recovers_planted_clock_seed() {
        let entry = seedlab_zoo::lookup("f1.mt_time.bx_3x").unwrap();
        let mut plant_env = Env::default();
        plant_env.unix_time = Some(5_000_123);
        let entropy = &entry.generator.replay(&plant_env, Window::Instant).unwrap()[0].raw;
        let mnemonic = seedlab_derive::mnemonic_from_entropy(entropy).unwrap();
        let (_, address) =
            seedlab_derive::mnemonic_to_address(&mnemonic, "", "m/44'/0'/0'/0/0").unwrap();

        let plan = Plan {
            spec_id: "f1.mt_time.bx_3x".into(),
            start: 5_000_000,
            end: 5_000_500,
            path: "m/44'/0'/0'/0/0".into(),
            passphrase: String::new(),
            target_address: address,
        };
        let budget = Budget {
            wall: Duration::from_secs(600),
            gpu_seconds: 0.0,
            max_candidates: 1_000_000,
        };
        let mut sink = VecSink::default();
        let (verdict, spent) = run_plan(entry.generator.as_ref(), &plan, &budget, &mut sink);

        match &verdict {
            Verdict::Recovered { proof, .. } => {
                assert_eq!(proof.candidate, "5000123");
                assert_eq!(spent.candidates, 124);
            }
            other => panic!("expected Recovered, got {other:?}"),
        }
    }

    #[test]
    fn budget_exceeded_returns_inconclusive() {
        let entry = seedlab_zoo::lookup("f1.mt_time.bx_3x").unwrap();
        let plan = Plan {
            spec_id: "f1.mt_time.bx_3x".into(),
            start: 0,
            end: 10_000_000_000,
            path: "m/44'/0'/0'/0/0".into(),
            passphrase: String::new(),
            target_address: "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA".into(),
        };
        let budget = Budget { wall: Duration::from_millis(50), gpu_seconds: 0.0, max_candidates: 1_000_000 };
        let mut sink = VecSink::default();
        let (verdict, _) = run_plan(entry.generator.as_ref(), &plan, &budget, &mut sink);
        assert!(matches!(
            verdict,
            Verdict::Inconclusive { reason: InconclusiveReason::BudgetExceeded }
        ));
    }
}
