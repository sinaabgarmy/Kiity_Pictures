//! `generate` — the control baseline: correct seed generation, modeled on
//! iancoleman/bip39 (https://github.com/iancoleman/bip39), implemented
//! locally on the same vector-verified derive chain.
//!
//! WHY THIS EXISTS: every zoo entry replays a *flawed* generator —
//! f1.mt_time.bx_3x has a 2^32 effective keyspace and must never mint real
//! keys. A measurement bench also needs the control: what a correct
//! generator looks like when wired through the same chain, so weak vs.
//! secure is directly comparable (keyspace_bits_forward: 256 vs 32; entropy
//! source: OS CSPRNG vs wall clock).
//!
//! The design mirrors iancoleman/bip39 step for step:
//!   1. entropy from the OS CSPRNG — there `window.crypto.getRandomValues`
//!      in the browser, here `getrandom::fill` (getrandom(2)/getentropy on
//!      Linux — the same OS trust base);
//!   2. BIP39 checksum embedding — a valid 12/15/18/21/24-word mnemonic
//!      (same word counts, same wordlist semantics as the tool);
//!   3. BIP39 -> BIP32 master -> derivation path -> the three standard
//!      address types shown in its table (BIP44 P2PKH `1...`, BIP49
//!      P2SH-P2WPKH `3...`, BIP84 P2WPKH bech32 `bc1q...`).
//! Our derivation chain is verified against the same official vectors the
//! tool targets: trezor/python-mnemonic vectors.json + BIP32 vectors
//! (`tests/vectors.rs`), and the BIP84 spec example (`tests` below).
//!
//! This module is deliberately NOT a zoo registry entry: zoo generators
//! replay deterministically from env; a secure CSPRNG must never (that is
//! exactly the property CVE-2023-39910 lacked).
//!
//! SCOPE: `seedlab generate` is for keys you own. The mnemonic reaches
//! stdout only behind `--confirm-own-key` — the same gate as `test`;
//! addresses are public information and print by default, as iancoleman's
//! table does.

use zeroize::Zeroizing;

/// BIP39 word count <-> entropy size. The mapping is fixed by the spec:
/// 12 words = 128 bits, 15 = 160, 18 = 192, 21 = 224, 24 = 256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordCount {
    W12,
    W15,
    W18,
    W21,
    W24,
}

impl WordCount {
    pub fn from_usize(words: usize) -> Option<Self> {
        match words {
            12 => Some(Self::W12),
            15 => Some(Self::W15),
            18 => Some(Self::W18),
            21 => Some(Self::W21),
            24 => Some(Self::W24),
            _ => None,
        }
    }

    pub fn words(self) -> usize {
        match self {
            Self::W12 => 12,
            Self::W15 => 15,
            Self::W18 => 18,
            Self::W21 => 21,
            Self::W24 => 24,
        }
    }

    pub fn entropy_bits(self) -> usize {
        match self {
            Self::W12 => 128,
            Self::W15 => 160,
            Self::W18 => 192,
            Self::W21 => 224,
            Self::W24 => 256,
        }
    }

    /// Effective forward keyspace in bits. A zoo entry with a clock seed
    /// reports 32.0 here; a correct 24-word generator reports 256.0 — that
    /// gap IS the research subject.
    pub fn keyspace_bits(self) -> f64 {
        self.entropy_bits() as f64
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GenerateError {
    #[error("OS CSPRNG failed: {0}")]
    Rng(#[from] getrandom::Error),
    #[error("unsupported entropy size {0} bits (BIP39 allows 128/160/192/224/256)")]
    EntropyBits(usize),
}

/// Fresh entropy from the OS CSPRNG. On Linux this is getrandom(2) — the
/// same OS trust base iancoleman/bip39 relies on in the browser via
/// `window.crypto.getRandomValues`. The buffer is zeroized on drop.
pub fn generate_entropy(bits: usize) -> Result<Zeroizing<Vec<u8>>, GenerateError> {
    match bits {
        128 | 160 | 192 | 224 | 256 => {}
        _ => return Err(GenerateError::EntropyBits(bits)),
    }
    let mut buf = Zeroizing::new(vec![0u8; bits / 8]);
    getrandom::fill(&mut buf)?;
    Ok(buf)
}

/// OS CSPRNG entropy -> valid BIP39 mnemonic (checksum embedded). The caller
/// owns the string: print it once, store it offline, and never pipe it.
pub fn generate_mnemonic(words: WordCount) -> Result<String, GenerateError> {
    let entropy = generate_entropy(words.entropy_bits())?;
    Ok(crate::mnemonic_from_entropy(&entropy)
        .expect("BIP39 accepts every BIP39-legal entropy size"))
}

/// One row of the iancoleman-style address table.
#[derive(Clone, Debug)]
pub struct AddressRow {
    /// "bip44" | "bip49" | "bip84"
    pub purpose: &'static str,
    /// Full derivation path, e.g. "m/49'/0'/0'/0/0".
    pub path: String,
    /// Mainnet address string (base58check or bech32).
    pub address: String,
}

/// The three standard address types for `index` of account 0 — the columns
/// iancoleman/bip39 shows for a mnemonic. Addresses are public information;
/// the mnemonic is never returned here.
pub fn address_rows(
    mnemonic: &str,
    passphrase: &str,
    index: u32,
) -> Result<Vec<AddressRow>, DeriveError> {
    let seed = match crate::try_mnemonic_to_seed(mnemonic, passphrase) {
        Some(seed) => Zeroizing::new(seed),
        None => return Err(DeriveError::InvalidMnemonic),
    };
    let master = crate::master_key(&seed);
    let mut rows = Vec::with_capacity(3);
    for (purpose, purpose_num) in [("bip44", 44u32), ("bip49", 49), ("bip84", 84)] {
        let path = format!("m/{purpose_num}'/0'/0'/0/{index}");
        let k = crate::derive(&master, &path)?;
        let address = match purpose_num {
            44 => crate::to_p2pkh(&k)?.to_string(),
            49 => crate::to_p2sh_p2wpkh(&k)?.to_string(),
            _ => crate::to_p2wpkh(&k)?.to_string(),
        };
        rows.push(AddressRow { purpose, path, address });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical all-zeros-entropy mnemonic — the row the whole repo pins.
    /// Every expected value below was computed independently by
    /// `scripts/crosscheck_addr_types.py` (pure-Python secp256k1 +
    /// base58check + bech32, zero shared code with the Rust crates); the
    /// BIP84 index-0 address is additionally the published BIP84 example.
    const CANONICAL: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn word_count_maps_to_entropy_bits() {
        for (words, bits) in [(12usize, 128usize), (15, 160), (18, 192), (21, 224), (24, 256)] {
            let wc = WordCount::from_usize(words).expect("legal word count");
            assert_eq!(wc.words(), words);
            assert_eq!(wc.entropy_bits(), bits);
            assert_eq!(wc.keyspace_bits(), bits as f64);
        }
        assert!(WordCount::from_usize(13).is_none());
        assert!(WordCount::from_usize(16).is_none());
        assert!(WordCount::from_usize(0).is_none());
    }

    #[test]
    fn entropy_has_the_requested_size_and_is_fresh() {
        for bits in [128usize, 160, 192, 224, 256] {
            let e = generate_entropy(bits).expect("legal size");
            assert_eq!(e.len(), bits / 8);
        }
        let a = generate_entropy(256).unwrap();
        let b = generate_entropy(256).unwrap();
        assert_ne!(*a, *b, "two OS-CSPRNG draws must differ");
    }

    #[test]
    fn entropy_size_outside_bip39_is_rejected() {
        assert!(matches!(generate_entropy(100), Err(GenerateError::EntropyBits(100))));
        assert!(matches!(generate_entropy(512), Err(GenerateError::EntropyBits(512))));
    }

    #[test]
    fn generated_mnemonic_roundtrips() {
        for wc in [WordCount::W12, WordCount::W15, WordCount::W18, WordCount::W21, WordCount::W24] {
            let m = generate_mnemonic(wc).expect("os csprng");
            assert_eq!(m.split_whitespace().count(), wc.words());
            // Parsing back proves the embedded checksum is valid.
            assert!(crate::try_mnemonic_to_seed(&m, "seedlab").is_some());
        }
    }

    #[test]
    fn address_table_matches_independent_python() {
        let rows = address_rows(CANONICAL, "", 0).expect("canonical mnemonic derives");
        let want = [
            ("bip44", "m/44'/0'/0'/0/0", "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"),
            ("bip49", "m/49'/0'/0'/0/0", "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"),
            ("bip84", "m/84'/0'/0'/0/0", "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
        ];
        assert_eq!(rows.len(), want.len());
        for (r, (purpose, path, address)) in rows.iter().zip(want) {
            assert_eq!(r.purpose, purpose);
            assert_eq!(r.path, path);
            assert_eq!(r.address, address);
        }
        // Passphrase sensitivity: the TREZOR row, computed independently by
        // the same Python script.
        let rows = address_rows(CANONICAL, "TREZOR", 0).expect("derives");
        assert_eq!(rows[0].address, "1PEha8dk5Me5J1rZWpgqSt5F4BroTBLS5y");
        assert_eq!(rows[2].address, "bc1qv5rmq0kt9yz3pm36wvzct7p3x6mtgehjul0feu");
    }

    #[test]
    fn address_table_index_one_matches_independent_python() {
        let rows = address_rows(CANONICAL, "", 1).expect("derives");
        let want = [
            ("bip44", "m/44'/0'/0'/0/1", "1Ak8PffB2meyfYnbXZR9EGfLfFZVpzJvQP"),
            ("bip49", "m/49'/0'/0'/0/1", "3LtMnn87fqUeHBUG414p9CWwnoV6E2pNKS"),
            ("bip84", "m/84'/0'/0'/0/1", "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g"),
        ];
        for (r, (purpose, path, address)) in rows.iter().zip(want) {
            assert_eq!(r.purpose, purpose);
            assert_eq!(r.path, path);
            assert_eq!(r.address, address);
        }
    }

    #[test]
    fn invalid_mnemonic_is_reported_not_panic() {
        // Bad checksum: last word should be "about" for this entropy.
        assert!(matches!(
            address_rows(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
                "",
                0,
            ),
            Err(DeriveError::InvalidMnemonic)
        ));
    }
}
