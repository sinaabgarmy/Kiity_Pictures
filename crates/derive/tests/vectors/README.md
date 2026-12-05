# Test vectors

- `bip32_vectors.json` — official BIP32 test vectors 1 and 2 from
  bitcoin/bips `bip-0032.mediawiki`, vendored verbatim.
- `bip39_vectors.json` — official BIP39 vectors from
  [trezor/python-mnemonic](https://github.com/trezor/python-mnemonic/blob/master/vectors.json).
  This copy carries the **english** wordlist (the 24 rows consumed by
  `seedlab-derive` tests and by `scripts/crosscheck_derive.py`); the upstream
  file additionally contains 11 further wordlists (chinese_simplified,
  chinese_traditional, czech, french, italian, japanese, korean, portuguese,
  spanish, russian, turkish) that no code in this repository reads.

To refresh either file from upstream:

```sh
curl -o crates/derive/tests/vectors/bip39_vectors.json \
  https://raw.githubusercontent.com/trezor/python-mnemonic/master/vectors.json
```

`cargo nextest run -p seedlab-derive` must pass 100% after any refresh, no skips.
