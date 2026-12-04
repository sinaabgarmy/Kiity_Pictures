//! Identity types. Every hash is a plain `[u8; 32]` wrapper — Display is hex,
//! Serde is hex strings. The join key across languages is
//! `(spec_hash, env_hash, window)`, never a row index.

use serde::{Deserialize, Serialize};

macro_rules! hash32 {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }
        }

        impl From<[u8; 32]> for $name {
            fn from(v: [u8; 32]) -> Self { Self(v) }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&hex::encode(self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&hex::encode(self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                let mut out = [0u8; 32];
                hex::decode_to_slice(&s, &mut out).map_err(serde::de::Error::custom)?;
                Ok(Self(out))
            }
        }
    };
}

hash32! {
    /// BLAKE3 of the generator spec (id + family + vulnerable-line provenance).
    /// Two runs agree only if this matches.
    SpecHash
}

hash32! {
    /// BLAKE3 of the canonical serialization of an `Env`.
    EnvHash
}

hash32! {
    /// BLAKE3(raw || spec || env || window). See `core::trace_id`.
    TraceId
}

/// Stable index into the plan vocabulary (the hypothesis list is versioned with
/// the contract, so a `u16` index is portable across the FFI).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct HypothesisId(pub u16);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_roundtrips_as_hex() {
        let h = EnvHash([7u8; 32]);
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(json, "\"07".to_owned() + &"07".repeat(31) + "\"");
        let back: EnvHash = serde_json::from_str(&json).unwrap();
        assert_eq!(back, h);
    }

    #[test]
    fn trace_id_is_deterministic() {
        let spec = SpecHash([1; 32]);
        let env = EnvHash([2; 32]);
        let a = crate::trace_id(b"raw", &spec, &env, b"w1");
        let b = crate::trace_id(b"raw", &spec, &env, b"w1");
        let c = crate::trace_id(b"raw", &spec, &env, b"w2");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
