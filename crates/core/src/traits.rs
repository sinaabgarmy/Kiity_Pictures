//! The `Generator` trait — Rust owns generator semantics; Python owns the
//! hardware cost model. `keyspace_bits()` and `invert_gain_bits()` live next to
//! `replay()` so Python can compute cost labels honestly without knowing any
//! generator's internals.

use crate::ids::SpecHash;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Which family the flaw belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Family {
    /// Code flaw in generator selection / PRNG seeding.
    F1,
    /// Broken entropy source at key-generation time.
    F2,
    /// Invertible / algebraically weakened expansion (incl. nonce reuse).
    F3,
    /// Environmental: VM snapshots, cloned containers, boot clocks.
    F4,
}

/// Stable description of a generator. Serialized into every trace batch.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Spec {
    /// e.g. "f1.mt_time.bx_3x"
    pub id: String,
    pub family: Family,
    /// CVE id, if one exists. F4 entries are synthesized and have none.
    pub cve: Option<String>,
    /// Affected version range, e.g. "3.0.0..=3.6.0".
    pub versions: String,
    /// Git sha of the exact vulnerable line, when known from a fix commit.
    pub verified_commit: Option<String>,
    /// true if the generator is replayed from a published disclosure /
    /// ground truth; false if synthesized (reviewer-facing provenance flag).
    pub observed: bool,
}

impl Spec {
    pub fn hash(&self) -> SpecHash {
        let canon =
            serde_json::to_vec(self).expect("Spec serialization cannot fail on owned types");
        SpecHash(*blake3::hash(&canon).as_bytes())
    }
}

/// The environment in which a key was (hypothetically) generated.
/// Kept deliberately small and JSON-round-trippable across the FFI.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Env {
    /// Unix seconds at generation time (F1/F4 axis).
    #[serde(default)]
    pub unix_time: Option<u64>,
    /// Optional pid (F2 debian/PID axis).
    #[serde(default)]
    pub pid: Option<u32>,
    /// Free-form generator-specific parameters; canonicalized via sorted JSON.
    #[serde(default)]
    pub extra: std::collections::BTreeMap<String, serde_json::Value>,
}

impl Env {
    pub fn env_hash(&self) -> crate::ids::EnvHash {
        let mut canon = std::collections::BTreeMap::new();
        if let Some(t) = self.unix_time {
            canon.insert("unix_time".to_string(), serde_json::json!(t));
        }
        if let Some(p) = self.pid {
            canon.insert("pid".to_string(), serde_json::json!(p));
        }
        for (k, v) in &self.extra {
            canon.insert(k.clone(), v.clone());
        }
        let bytes =
            serde_json::to_vec(&canon).expect("BTreeMap<Value> serialization cannot fail");
        crate::ids::EnvHash(*blake3::hash(&bytes).as_bytes())
    }
}

/// An observation window: how much output of a generator we get to see.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Window {
    /// A single generation event (e.g. one `bx seed -b 256` call).
    Instant,
    /// `n` consecutive outputs — needed for PRNG state recovery / MT ID.
    Stream(u32),
}

impl Window {
    pub fn instant() -> Self {
        Window::Instant
    }
    pub fn tag(&self) -> String {
        match self {
            Window::Instant => "instant".to_string(),
            Window::Stream(n) => format!("stream:{n}"),
        }
    }
}

/// One replayed generation event: the raw generator output plus the identity
/// that pins it to (spec, env, window).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trace {
    pub id: crate::ids::TraceId,
    pub spec_hash: SpecHash,
    pub env_hash: crate::ids::EnvHash,
    pub window_tag: String,
    /// Raw generator output (entropy bytes, seed bytes, ...). Sensitive:
    /// zeroized on drop.
    #[serde(with = "hex_bytes")]
    pub raw: Vec<u8>,
    /// log2 of the unknown keyspace forward, from `Generator::keyspace_bits`.
    /// Rust writes this field; Python never overwrites it.
    pub keyspace_bits_forward: f64,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        self.raw.zeroize();
    }
}

/// A derived key result handed to `invert()` (F3's trick: recover the ORIGINAL
/// seed state instead of brute-forcing forward).
#[derive(Clone, Debug)]
pub struct DerivedKey {
    /// The derived private key bytes (e.g. 32-byte secp256k1 scalar).
    pub key: Vec<u8>,
    /// The derivation path applied after the generator, e.g. "m/44'/0'/0'/0/0".
    pub path: String,
}

/// The original pre-expansion seed state recovered by `invert()`.
pub struct SeedState(pub Vec<u8>);

/// Errors from `replay`.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ReplayError {
    #[error("unsupported environment for generator {0}")]
    UnsupportedEnv(&'static str),
    #[error("invalid environment: {0}")]
    InvalidEnv(String),
    #[error("window too large (requested {0})")]
    WindowTooLarge(u32),
}

/// The contract every zoo generator implements.
pub trait Generator: Send + Sync {
    fn spec(&self) -> &Spec;

    /// Deterministically replay one generation event (or `Window::Stream(n)`
    /// consecutive outputs) in `env`. MUST be byte-identical across machines.
    fn replay(&self, env: &Env, w: Window) -> Result<Vec<Trace>, ReplayError>;

    /// Bulk replay for dataset generation (the PyO3 hot path).
    fn replay_many(&self, env: &Env, n: u64) -> Result<Vec<Trace>, ReplayError> {
        let w = match self.window_for(n) {
            Some(w) => w,
            None => return Err(ReplayError::WindowTooLarge(n as u32)),
        };
        self.replay(env, w)
    }

    /// Window shape for `n` events; `None` if n exceeds generator limits.
    fn window_for(&self, n: u64) -> Option<Window> {
        Some(if n == 1 { Window::Instant } else { Window::Stream(n as u32) })
    }

    /// F3's whole trick: if the key was produced by an invertible expansion,
    /// recover the ORIGINAL seed state instead of brute-forcing forward.
    fn invert(&self, _k: &DerivedKey) -> Option<SeedState> {
        None
    }

    /// log2 of the unknown keyspace, given this environment.
    /// e.g. mt19937 seeded from 32-bit time => 32.0
    fn keyspace_bits(&self, env: &Env) -> f64;

    /// bits of search saved by `invert()` — used in `label_cost_bits`.
    fn invert_gain_bits(&self, _env: &Env) -> f64 {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_hash_is_stable() {
        let s = Spec {
            id: "f1.mt_time.bx_3x".into(),
            family: Family::F1,
            cve: Some("CVE-2023-39910".into()),
            versions: "3.0.0..=3.6.0".into(),
            verified_commit: None,
            observed: true,
        };
        let a = s.hash();
        let b = s.hash();
        assert_eq!(a, b);
    }

    #[test]
    fn env_hash_ignores_field_order_in_extra() {
        let mut e1 = Env::default();
        e1.unix_time = Some(0);
        e1.extra.insert("a".into(), serde_json::json!(1));
        e1.extra.insert("b".into(), serde_json::json!(2));
        let mut e2 = Env::default();
        e2.unix_time = Some(0);
        e2.extra.insert("b".into(), serde_json::json!(2));
        e2.extra.insert("a".into(), serde_json::json!(1));
        assert_eq!(e1.env_hash(), e2.env_hash());
    }
}
