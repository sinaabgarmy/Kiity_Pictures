//! Full official BIP39 vector sweep — every english row from
//! trezor/python-mnemonic vectors.json (vendored verbatim in `vectors/`).
//! `cargo nextest run -p seedlab-derive` must be 100%, no skips.

use serde_json::Value;

#[test]
fn bip39_english_vectors_all_pass() {
    let all: Value = serde_json::from_str(include_str!("vectors/bip39_vectors.json"))
        .expect("vectors.json parses");
    let rows: Vec<Value> = all["english"]
        .as_array()
        .expect("english array")
        .clone();

    let mut checked = 0;
    for row in &rows {
        let mnemonic = row[1].as_str().expect("mnemonic");
        let want_seed = row[2].as_str().expect("seed");
        // The vendored official vector set uses passphrase "TREZOR" for every
        // row (verified independently against PBKDF2).
        let seed = seedlab_derive::try_mnemonic_to_seed(mnemonic, "TREZOR").expect("valid mnemonic");
        let got = hex::encode(seed);
        assert_eq!(got, want_seed, "mnemonic: {mnemonic}");
        checked += 1;
    }
    assert!(checked >= 24, "expected the full official english set, got {checked} rows");
}
