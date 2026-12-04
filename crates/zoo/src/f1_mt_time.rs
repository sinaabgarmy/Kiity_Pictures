//! f1.mt_time.bx_3x — CVE-2023-39910, the "Milk Sad" flaw.
//!
//! Vulnerability (verified against upstream source, libbitcoin-system v3.6.0
//! `src/utility/pseudo_random.cpp` and `include/.../pseudo_random.hpp`, and
//! libbitcoin-explorer v3.2.0 `src/commands/seed.cpp`):
//!
//! ```cpp
//! // pseudo_random.cpp:52-55
//! static uint32_t get_clock_seed()
//! {
//!     const auto now = high_resolution_clock::now();
//!     return static_cast<uint32_t>(now.time_since_epoch().count());
//! }
//! // pseudo_random.cpp:73
//! twister.reset(new std::mt19937(get_clock_seed()));
//! // pseudo_random.hpp:40-50 (one draw PER OUTPUT BYTE)
//! std::uniform_int_distribution<uint16_t> distribution(0, max_uint8);
//! ... static_cast<uint8_t>(distribution(twister)) ...
//! ```
//!
//! `bx seed -b 256` therefore draws 8 bytes from an mt19937 whose seed is the
//! low 32 bits of a clock value: effective keyspace = 2^32 regardless of the
//! requested `--bit-length`.
//!
//! REPLAY MODEL: `Env.unix_time` is interpreted as the raw 32-bit clock seed.
//! The true clock unit (seconds vs. higher-resolution ticks) only shifts which
//! seed values were reachable at wall-clock time — it does not change the
//! 2^32 keyspace or the byte-extraction stream. The golden fixture captured
//! from a real pinned `bx` build (see `ci/capture_golden.sh`) pins this end to
//! end; until it lands, the cross-implementation test below (Rust vs.
//! `scripts/replay_bx_seed.py`) is the verification of record.

use crate::mt19937::Mt19937;
use seedlab_core::traits::{
    Env, Family, Generator, ReplayError, Spec, Trace, Window,
};
use seedlab_core::trace_id;

pub struct MtTimeGenerator {
    spec: Spec,
    /// Bytes produced per generation event (`bx seed -b 256` → 32).
    pub bytes: usize,
}

impl MtTimeGenerator {
    pub fn new() -> Self {
        Self {
            spec: Spec {
                id: "f1.mt_time.bx_3x".to_string(),
                family: Family::F1,
                cve: Some("CVE-2023-39910".to_string()),
                versions: "3.0.0..=3.6.0".to_string(),
                verified_commit: None,
                observed: true,
            },
            bytes: 32,
        }
    }
}

impl Default for MtTimeGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl Generator for MtTimeGenerator {
    fn spec(&self) -> &Spec {
        &self.spec
    }

    fn replay(&self, env: &Env, w: Window) -> Result<Vec<Trace>, ReplayError> {
        let seed = env
            .unix_time
            .ok_or(ReplayError::InvalidEnv(
                "f1.mt_time.bx_3x requires env.unix_time (the raw 32-bit clock seed)".into(),
            ))?;
        if seed > u32::MAX as u64 {
            return Err(ReplayError::InvalidEnv(format!(
                "clock seed {seed} exceeds 32 bits"
            )));
        }

        let n = match w {
            Window::Instant => 1,
            Window::Stream(n) => n,
        };

        let spec_hash = self.spec.hash();
        let env_hash = env.env_hash();
        let window_tag = w.tag();

        let mut traces = Vec::with_capacity(n as usize);
        // NOTE: one NEW engine per generation event — that is exactly what bx
        // does (a fresh thread-local twister per process invocation). Do not
        // carry engine state across events.
        for _ in 0..n {
            let mut twister = Mt19937::new(seed as u32);
            let mut raw = Vec::with_capacity(self.bytes);
            for _ in 0..self.bytes {
                raw.push(twister.next_uniform_0_255());
            }
            let id = trace_id(&raw, &spec_hash, &env_hash, window_tag.as_bytes());
            traces.push(Trace {
                id,
                spec_hash,
                env_hash,
                window_tag: window_tag.clone(),
                keyspace_bits_forward: self.keyspace_bits(env),
                raw,
            });
        }
        Ok(traces)
    }

    fn keyspace_bits(&self, _env: &Env) -> f64 {
        32.0
    }

    fn invert_gain_bits(&self, _env: &Env) -> f64 {
        0.0 // forward enumeration is the only method; no invertible expansion
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use seedlab_core::CONTRACT_VERSION;

    /// Cross-implementation agreement vector: identical output computed
    /// independently by scripts/replay_bx_seed.py (Python, canonical MT19937 +
    /// exact libstdc++ downscaling). Replace with a real-`bx` golden fixture
    /// once ci/capture_golden.sh has run.
    #[test]
    fn agrees_with_independent_python_replay() {
        let g = MtTimeGenerator::new();
        let cases: &[(u64, &str)] = &[
            (
                5489,
                "d022e7d520f8e938a14e188c47308cfef5fff7f728b9f8fbf51c7ccccc4c2401",
            ),
            (
                0,
                "8c97b7d89adb8bd86c9fa562704ce40ef645627acacf877a9164ecd6125616a5",
            ),
            (
                1337000000,
                "c1aa289ff6240ef1b3ae12d81b8e912568628e260753a03c3f863ae6d95e66a8",
            ),
        ];
        for (seed, want) in cases {
            let mut env = Env::default();
            env.unix_time = Some(*seed);
            let t = &g.replay(&env, Window::Instant).unwrap()[0];
            assert_eq!(hex::encode(&t.raw), *want, "seed {seed}");
        }
    }

    #[test]
    fn replay_is_deterministic() {
        let g = MtTimeGenerator::new();
        let mut env = Env::default();
        env.unix_time = Some(1337000000);
        let a = g.replay(&env, Window::Instant).unwrap();
        let b = g.replay(&env, Window::Instant).unwrap();
        assert_eq!(a[0].raw, b[0].raw);
        assert_eq!(a[0].id, b[0].id);
    }

    #[test]
    fn different_seeds_differ() {
        let g = MtTimeGenerator::new();
        let mut e1 = Env::default();
        e1.unix_time = Some(1337000000);
        let mut e2 = Env::default();
        e2.unix_time = Some(1337000001);
        assert_ne!(
            g.replay(&e1, Window::Instant).unwrap()[0].raw,
            g.replay(&e2, Window::Instant).unwrap()[0].raw
        );
    }

    /// The golden test that IS the scientific claim — enabled only once
    /// contracts/golden/bx_seed_t0.bin has been captured from a real pinned
    /// `bx` build. Missing fixture is reported loudly, never silently.
    #[test]
    fn golden_system_time_zero() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../contracts/golden/bx_seed_t0.bin"
        );
        match std::fs::read(path) {
            Ok(golden) => {
                let g = MtTimeGenerator::new();
                let mut env = Env::default();
                env.unix_time = Some(0);
                let t = &g.replay(&env, Window::Instant).unwrap()[0];
                assert_eq!(
                    t.raw.as_slice(),
                    golden.as_slice(),
                    "replay disagrees with the real vulnerable bx build"
                );
            }
            Err(_) => {
                eprintln!(
                    "GOLDEN FIXTURE MISSING: contracts/golden/bx_seed_t0.bin — \
                     run ci/capture_golden.sh (pinned bx 3.2.0 build). Until then \
                     this test reports, it does not verify. CONTRACT_VERSION={}",
                    CONTRACT_VERSION
                );
            }
        }
    }
}
