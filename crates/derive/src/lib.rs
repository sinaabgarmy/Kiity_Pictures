//! seedlab-derive: BIP39 mnemonic → seed → BIP32 master key → derivation →
//! P2PKH address.
//!
//! A derivation bug here silently invalidates every label produced downstream;
//! it is only catchable by the official vectors in `tests/vectors/`, never by
//! inspection. If any vector test fails, do not proceed to `seedlab-zoo`.

pub mod generate;

use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::{Address, AddressType, Network};
use seedlab_core::traits::DerivedKey;
use std::str::FromStr;
use zeroize::{Zeroize, Zeroizing};

/// PBKDF2-HMAC-SHA512, 2048 iterations — BIP39 seed derivation.
/// Panics only on a non-BIP39 mnemonic; use `try_mnemonic_to_seed` upstream.
pub fn mnemonic_to_seed(m: &str, passphrase: &str) -> [u8; 64] {
    let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, m)
        .expect("invalid BIP39 mnemonic");
    mnemonic.to_seed(passphrase)
}

pub fn try_mnemonic_to_seed(m: &str, passphrase: &str) -> Option<[u8; 64]> {
    bip39::Mnemonic::parse_in(bip39::Language::English, m)
        .ok()
        .map(|mn| mn.to_seed(passphrase))
}

/// HMAC-SHA512 "Bitcoin seed" → BIP32 master extended private key.
pub fn master_key(seed: &[u8; 64]) -> Xpriv {
    Xpriv::new_master(Network::Bitcoin, seed).expect("seed length is fixed at 64")
}

/// Derive `path` from `xprv`.
pub fn derive(xprv: &Xprv, path: &str) -> Result<Xprv, DeriveError> {
    let dp = DerivationPath::from_str(path)?;
    Ok(xprv.derive_priv(&secp_ctx(), &dp)?)
}

/// Extended private key alias so callers do not need the `bitcoin` crate.
pub type Xprv = Xpriv;

/// Compressed public key of an extended private key (shared by the address
/// helpers; signing-only context suffices — no verification needed here).
fn compressed_pk(k: &Xprv) -> Result<bitcoin::CompressedPublicKey, DeriveError> {
    let secp = secp_ctx();
    let pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &k.private_key);
    Ok(bitcoin::CompressedPublicKey(pk))
}

/// P2PKH mainnet address from an extended private key.
pub fn to_p2pkh(k: &Xprv) -> Result<Address, DeriveError> {
    Ok(Address::p2pkh(compressed_pk(k)?, Network::Bitcoin))
}

/// P2SH-P2WPKH mainnet address (BIP49, the `3...` nested-segwit form).
pub fn to_p2sh_p2wpkh(k: &Xprv) -> Result<Address, DeriveError> {
    Ok(Address::p2shwpkh(&compressed_pk(k)?, Network::Bitcoin))
}

/// P2WPKH mainnet bech32 address (BIP84, the `bc1q...` native-segwit form).
pub fn to_p2wpkh(k: &Xprv) -> Result<Address, DeriveError> {
    Ok(Address::p2wpkh(&compressed_pk(k)?, Network::Bitcoin))
}

/// Convenience: mnemonic → (xprv at path, address), the shape the search loop
/// consumes. The seed is zeroized on return.
pub fn mnemonic_to_address(m: &str, passphrase: &str, path: &str) -> Result<(Xprv, String), DeriveError> {
    let seed = Zeroizing::new(mnemonic_to_seed(m, passphrase));
    let master = master_key(&seed);
    let k = derive(&master, path)?;
    let addr = to_p2pkh(&k)?;
    Ok((k, addr.to_string()))
}

/// Wrap a raw 32-byte scalar as a `DerivedKey` for `Generator::invert()`.
pub fn derived_key(key: Vec<u8>, path: &str) -> DerivedKey {
    DerivedKey { key, path: path.to_string() }
}

/// BIP39 entropy → mnemonic words (the forward direction the search loop
/// uses: replayed raw entropy is a candidate mnemonic).
pub fn mnemonic_from_entropy(entropy: &[u8]) -> Option<String> {
    bip39::Mnemonic::from_entropy(entropy)
        .ok()
        .map(|m| m.to_string())
}

#[derive(Debug, thiserror::Error)]
pub enum DeriveError {
    #[error("invalid derivation path: {0}")]
    Path(#[from] bitcoin::bip32::Error),
    #[error("secp256k1 error: {0}")]
    Secp(#[from] bitcoin::secp256k1::Error),
    #[error("no address type support for {0:?}")]
    AddressType(AddressType),
    #[error("invalid BIP39 mnemonic (wordlist or checksum mismatch)")]
    InvalidMnemonic,
}

fn secp_ctx() -> bitcoin::secp256k1::Secp256k1<bitcoin::secp256k1::SignOnly> {
    bitcoin::secp256k1::Secp256k1::signing_only()
}

/// Keep the zeroize import honest: raw secrets leaving this crate go through
/// `Zeroizing`. (Public API returns xprv objects; rust-bitcoin handles those.)
#[allow(dead_code)]
fn _zeroize_helper(buf: &mut Vec<u8>) {
    buf.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical all-zeros-entropy mnemonic (12 words). The full official BIP39
    /// vector set is exercised in `tests/vectors.rs`; here we pin one row.
    const BIP39_12W: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// Official vector (trezor/python-mnemonic vectors.json, english, row 1).
    /// The vendored vector set uses passphrase "TREZOR" throughout (verified
    /// against PBKDF2 independently).
    #[test]
    fn bip39_seed_matches_official_vector() {
        let seed = mnemonic_to_seed(BIP39_12W, "TREZOR");
        let mut expected = [0u8; 64];
        hex::decode_to_slice(
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
            &mut expected,
        )
        .unwrap();
        assert_eq!(seed, expected);

        let master = master_key(&seed);
        assert_eq!(
            master.to_string(),
            "xprv9s21ZrQH143K3h3fDYiay8mocZ3afhfULfb5GX8kCBdno77K4HiA15Tg23wpbeF1pLfs1c5SPmYHrEpTuuRhxMwvKDwqdKiGJS9XFKzUsAF"
        );
    }

    #[test]
    fn invalid_mnemonic_is_rejected() {
        // Wrong checksum: last word should be "about" for this entropy.
        assert!(try_mnemonic_to_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
            ""
        ).is_none());
    }

    /// BIP32 test vector 1 (seed 000102030405060708090a0b0c0d0e0f): derive
    /// every chain and compare the serialized xprv against the BIP.
    #[test]
    fn bip32_vector1_all_chains() {
        let mut seed = [0u8; 16];
        hex::decode_to_slice("000102030405060708090a0b0c0d0e0f", &mut seed).unwrap();
        let master = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
        let vec: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/vectors/bip32_vectors.json"
        ))
        .unwrap();
        for (path, want) in vec["vector1"]["chains"].as_object().unwrap() {
            let k = derive(&master, path).unwrap();
            assert_eq!(k.to_string(), want.as_str().unwrap(), "chain {path}");
        }
    }

    /// BIP32 test vector 2 (64-byte seed) — catches the classic bug of
    /// zero-padding the master key incorrectly.
    #[test]
    fn bip32_vector2_all_chains() {
        let mut seed = [0u8; 64];
        hex::decode_to_slice(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
            &mut seed,
        )
        .unwrap();
        let master = Xpriv::new_master(Network::Bitcoin, &seed).unwrap();
        let vec: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/vectors/bip32_vectors.json"
        ))
        .unwrap();
        for (path, want) in vec["vector2"]["chains"].as_object().unwrap() {
            let k = derive(&master, path).unwrap();
            assert_eq!(k.to_string(), want.as_str().unwrap(), "chain {path}");
        }
    }

    #[test]
    fn p2pkh_address_matches_independent_python_derivation() {
        // Cross-checked against scripts/crosscheck_derive.py (pure-Python
        // secp256k1 + base58check, zero shared code with this crate).
        let (_k, addr) = mnemonic_to_address(BIP39_12W, "", "m/44'/0'/0'/0/0").unwrap();
        assert_eq!(addr, "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
    }

    /// BIP49 (P2SH-P2WPKH) and BIP84 (P2WPKH bech32) — the other two columns
    /// iancoleman/bip39 displays — cross-checked against
    /// scripts/crosscheck_addr_types.py (pure-Python secp256k1 + base58check
    /// + bech32, zero shared code). The BIP84 value is additionally the
    /// published BIP84 spec example address.
    #[test]
    fn bip49_bip84_addresses_match_independent_python_derivation() {
        let seed = mnemonic_to_seed(BIP39_12W, "");
        let master = master_key(&seed);
        let k49 = derive(&master, "m/49'/0'/0'/0/0").unwrap();
        assert_eq!(
            to_p2sh_p2wpkh(&k49).unwrap().to_string(),
            "37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf"
        );
        let k84 = derive(&master, "m/84'/0'/0'/0/0").unwrap();
        assert_eq!(
            to_p2wpkh(&k84).unwrap().to_string(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
    }
}
