//! seedlab-zoo: flawed-generator replays. The scientific core.
//!
//! Each module is one generator with a doc comment naming the vulnerable line.
//! `registry()` is the stable list both Rust and (via the FFI) Python read.

pub mod f1_mt_time;
pub mod mt19937;

use seedlab_core::traits::{Env, Family, Generator, Spec};

/// One entry of the zoo: a flawed generator with full provenance.
pub struct ZooEntry {
    /// e.g. "f1.mt_time.bx_3x"
    pub id: &'static str,
    /// CVE id, if one exists. F4 entries are synthesized and have none.
    pub cve: Option<&'static str>,
    /// Affected version range, e.g. "3.0.0..=3.6.0".
    pub versions: &'static str,
    pub family: Family,
    /// true = replayed from a published disclosure / upstream source;
    /// false = synthesized (no CVE, no published fixture).
    pub observed: bool,
    /// Git sha of the exact vulnerable line, when known from a fix commit.
    pub verified_commit: Option<&'static str>,
    pub generator: Box<dyn Generator>,
}

impl ZooEntry {
    pub fn spec(&self) -> Spec {
        Spec {
            id: self.id.to_string(),
            family: self.family,
            cve: self.cve.map(str::to_string),
            versions: self.versions.to_string(),
            verified_commit: self.verified_commit.map(str::to_string),
            observed: self.observed,
        }
    }
}

/// The registry. Keep ids stable: they are join keys downstream.
pub fn registry() -> &'static [ZooEntry] {
    static REGISTRY: std::sync::OnceLock<Vec<ZooEntry>> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(|| {
        vec![ZooEntry {
            id: "f1.mt_time.bx_3x",
            cve: Some("CVE-2023-39910"),
            versions: "3.0.0..=3.6.0",
            family: Family::F1,
            observed: true,
            verified_commit: None, // capture via ci/capture_golden.sh, then pin sha
            generator: Box::new(f1_mt_time::MtTimeGenerator::new()),
        }]
        // Pending entries (implement after golden capture / disclosure replay):
        //   f1.mt_device.trustwallet | f2.debian.openssl | f2.android.securerandom
        //   f3.profanity.seed32      | f3.nonce.reuse       | f3.nonce.biased
        //   f3.nonce.halfhalf        | f4.* (synthesized, observed: false)
    })
}

/// Lookup by spec id.
pub fn lookup(spec_id: &str) -> Option<&'static ZooEntry> {
    registry().iter().find(|e| e.id == spec_id)
}

/// Whether an environment is plausibly in-range for an entry (used by the CLI
/// to warn when replaying an environment the generator never produced).
pub fn env_in_range(entry: &ZooEntry, _env: &Env) -> bool {
    match entry.family {
        Family::F1 | Family::F2 | Family::F3 => true,
        Family::F4 => false, // synthesized environments only
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_are_unique() {
        let ids: Vec<&str> = registry().iter().map(|e| e.id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(ids.len(), sorted.len(), "duplicate zoo ids");
    }

    #[test]
    fn lookup_finds_bx() {
        assert!(lookup("f1.mt_time.bx_3x").is_some());
        assert!(lookup("does.not.exist").is_none());
    }
}
