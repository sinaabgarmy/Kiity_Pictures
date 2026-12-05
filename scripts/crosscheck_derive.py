#!/usr/bin/env python3
"""Independent BIP39+BIP32+P2PKH cross-check for seedlab-derive vectors.

Pure-Python: hashlib PBKDF2/HMAC-SHA512, textbook secp256k1, hand-rolled
base58check. Shares NO code with the Rust implementation; if Rust and this
script agree, the derivation is right. Run with -I (untrusted-file hygiene).
Also extracts the official BIP39 seed row for the canonical 12-word mnemonic.
"""
import sys, json, hashlib, hmac

B = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(p, q):
    if p is None: return q
    if q is None: return p
    if p[0] == q[0] and (p[1] + q[1]) % B == 0: return None
    if p == q:
        l = (3 * p[0] * p[0]) * pow(2 * p[1], B - 2, B) % B
    else:
        l = (q[1] - p[1]) * pow(q[0] - p[0], B - 2, B) % B
    x = (l * l - p[0] - q[0]) % B
    y = (l * (p[0] - x) - p[1]) % B
    return (x, y)

def mul(k, p=G):
    r = None
    while k:
        if k & 1: r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r

def ser_p(p):
    return bytes([2 + (p[1] & 1)]) + p[0].to_bytes(32, 'big')

def b58check(ver, payload):
    data = bytes([ver]) + payload
    h = hashlib.sha256(hashlib.sha256(data).digest()).digest()
    raw = data + h[:4]
    num = int.from_bytes(raw, 'big')
    s = ''
    while num:
        num, r = divmod(num, 58)
        s = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"[r] + s
    pad = 0
    for c in raw:
        if c: break
        pad += 1
    return '1' * pad + s

def mnemonic_to_seed(mnemonic, passphrase):
    return hashlib.pbkdf2_hmac('sha512', mnemonic.encode(), ('mnemonic' + passphrase).encode(), 2048)

def master(seed):
    I = hmac.new(b'Bitcoin seed', seed, hashlib.sha512).digest()
    return I[:32], I[32:]

def ckdpriv(k, c, idx):
    if idx >= 0x80000000:
        data = b'\x00' + k + idx.to_bytes(4, 'big')
    else:
        data = ser_p(mul(int.from_bytes(k, 'big'))) + idx.to_bytes(4, 'big')
    I = hmac.new(c, data, hashlib.sha512).digest()
    return ((int.from_bytes(I[:32], 'big') + int.from_bytes(k, 'big')) % N).to_bytes(32, 'big'), I[32:]

def parse_path(path):
    out = []
    for step in path.split('/')[1:]:
        if step.endswith("'") or step.endswith('H'):
            out.append(int(step[:-1]) + 0x80000000)
        else:
            out.append(int(step))
    return out

def derive_address(mnemonic, passphrase, path):
    seed = mnemonic_to_seed(mnemonic, passphrase)
    k, c = master(seed)
    for idx in parse_path(path):
        k, c = ckdpriv(k, c, idx)
    pub = ser_p(mul(int.from_bytes(k, 'big')))
    h = hashlib.new('ripemd160', hashlib.sha256(pub).digest()).digest()
    return b58check(0x00, h), k.hex()

MNEMONIC = " ".join(["abandon"] * 11) + " about"

if __name__ == '__main__':
    # 1) official BIP39 row for the canonical mnemonic + TREZOR passphrase
    with open('crates/derive/tests/vectors/bip39_vectors.json') as f:
        vecs = json.load(f)['english']
    for entropy, m, p, seed in vecs:
        if m == MNEMONIC and p == 'TREZOR':
            print('bip39_seed[TREZOR]:', seed)
            break
    # 2) independent address cross-check at m/44'/0'/0'/0/0, empty passphrase
    addr, key = derive_address(MNEMONIC, '', "m/44'/0'/0'/0/0")
    print('addr[m/44/0/0/0/0]:', addr)
    print('priv_hex:', key)
