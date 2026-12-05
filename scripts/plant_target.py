#!/usr/bin/env python3
"""Plant a target for the CLI end-to-end demo: given a clock seed, replay the
vulnerable bx seed stream (independent Python impl), build the BIP39 mnemonic,
derive the BIP44 P2PKH address (independent secp256k1 + base58check from
crosscheck_derive.py). Run with -I.

Usage (from the repo root):
  python3 -I scripts/plant_target.py <clock_seed> <english_wordlist.txt> [path]
Prints: mnemonic, address
"""
import hashlib
import importlib.util
import pathlib
import sys

_SCRIPTS = pathlib.Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Import the two independent implementations as modules (not running them).
replay = load('replay_bx_seed', str(_SCRIPTS / 'replay_bx_seed.py'))
cc = load('crosscheck', str(_SCRIPTS / 'crosscheck_derive.py'))

seed = int(sys.argv[1])
wordlist = [w.strip() for w in open(sys.argv[2]) if w.strip()]
path = sys.argv[3] if len(sys.argv) > 3 else "m/44'/0'/0'/0/0"

entropy = replay.bx_seed(seed, 32)

# entropy -> mnemonic (BIP39, canonical checksum)
def to_mnemonic(entropy):
    assert len(entropy) % 4 == 0 and len(entropy) >= 16
    bits = bin(int.from_bytes(entropy, 'big'))[2:].zfill(len(entropy) * 8)
    cs_len = len(entropy) * 8 // 32
    h = bin(int.from_bytes(hashlib.sha256(entropy).digest(), 'big'))[2:].zfill(256)
    allbits = bits + h[:cs_len]
    words = [wordlist[int(allbits[i * 11:(i + 1) * 11], 2)] for i in range(len(allbits) // 11)]
    return ' '.join(words)


mnemonic = to_mnemonic(entropy)
addr, key = cc.derive_address(mnemonic, '', path)
print('mnemonic:', mnemonic)
print('address:', addr)
