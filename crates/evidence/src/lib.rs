//! seedlab-evidence — chain ingestion, strictly read-only.
//!
//! The wild-prevalence oracle (BigQuery `crypto_bitcoin` / `ethereum_blockchain`
//! exports) lands here. Design constraints from the plan:
//! * ingestion is one-way: evidence data may NEVER be mixed into the replay
//!   training split (train on replay ground truth, validate prevalence on
//!   wild data, never one split);
//! * every dataset entering `data/` must have a manifest row (url, sha256,
//!   retrieval date, license) — see `data/README.md`.
//!
//! Skeleton only for v0.1: the schema constants live in `contracts/`.

/// Version marker so the Python side can detect an empty evidence crate.
pub const EVIDENCE_ABI: u32 = 0;

#[cfg(test)]
mod tests {
    #[test]
    fn placeholder_is_honest() {
        assert_eq!(super::EVIDENCE_ABI, 0, "evidence crate is a stub until BigQuery ingestion lands");
    }
}
