#!/usr/bin/env python3
"""Independent cross-check for seedlab's iancoleman-style address types.

Pure Python, zero shared code with the Rust crates:
  PBKDF2-HMAC-SHA512 (hashlib) -> BIP32 master (HMAC-SHA512) -> CKDpriv ->
  secp256k1 pubkey (hand-rolled modular arithmetic) -> hash160 ->
  BIP44 p2pkh / BIP49 p2sh-p2wpkh / BIP84 p2wpkh(bech32).

Mirrors the columns iancoleman/bip39 shows for a mnemonic.
"""
import hashlib
import hmac
import sys

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def inv(a, m=P):
    return pow(a, -1, m)

def pt_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0: return None
    if p1 == p2:
        lam = (3 * x1 * x1) * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)

def pt_mul(k, p=G):
    r = None
    while k:
        if k & 1: r = pt_add(r, p)
        p = pt_add(p, p)
        k >>= 1
    return r

def ser_compiled(pt):
    x, y = pt
    return bytes([2 + (y & 1)]) + x.to_bytes(32, "big")

def hash160(b):
    return hashlib.new("ripemd160", hashlib.sha256(b).digest()).digest()

def base58check(version, payload):
    data = version + payload
    chk = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data + chk, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    pad = len(data) - len(data.lstrip(b"\x00"))
    return "1" * pad + out

BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def bech32_polymod(values):
    GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= GEN[i]
    return chk

def bech32_hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]

def convertbits(data, frombits, tobits, pad=True):
    acc = 0; bits = 0; ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret

def bech32_encode(hrp, data):
    combined = bech32_hrp_expand(hrp) + data
    polymod = bech32_polymod(combined + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(BECH32_CHARSET[d] for d in data + checksum)

def p2wpkh_addr(pubkey_compiled):
    prog = convertbits(hash160(pubkey_compiled), 8, 5)
    return bech32_encode("bc", [0] + prog)

def mnemonic_to_seed(m, passphrase):
    return hashlib.pbkdf2_hmac("sha512", m.encode(), ("mnemonic" + passphrase).encode(), 2048)

def ckd_priv(k, c, index):
    hard = index >= 0x80000000
    data = (b"\x00" + k if hard else ser_compiled(pt_mul(int.from_bytes(k, "big")))) \
        + index.to_bytes(4, "big")
    I = hmac.new(c, data, hashlib.sha512).digest()
    kn = (int.from_bytes(I[:32], "big") + int.from_bytes(k, "big")) % N
    return kn.to_bytes(32, "big"), I[32:]

def derive_path(seed, path):
    I = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = I[:32], I[32:]
    for step in path.split("/")[1:]:
        hard = step.endswith("'") or step.endswith("h")
        idx = int(step.rstrip("'h")) + (0x80000000 if hard else 0)
        k, c = ckd_priv(k, c, idx)
    return k, c

def addresses_for(mnemonic, passphrase):
    seed = mnemonic_to_seed(mnemonic, passphrase)
    rows = {}
    for label, purpose in [("bip44_p2pkh", 44), ("bip49_p2sh_p2wpkh", 49), ("bip84_p2wpkh", 84)]:
        path = f"m/{purpose}'/0'/0'/0/0"
        k, _ = derive_path(seed, path)
        pk = ser_compiled(pt_mul(int.from_bytes(k, "big")))
        h = hash160(pk)
        if purpose == 44:
            addr = base58check(b"\x00", h)
        elif purpose == 49:
            redeem = bytes([0, 20]) + h            # OP_0 <20-byte push> = 0014...
            addr = base58check(b"\x05", hash160(redeem))
        else:
            addr = p2wpkh_addr(pk)
        rows[label] = {"path": path, "address": addr, "pubkey": pk.hex(), "privkey": k.hex()}
    return rows

if __name__ == "__main__":
    mnemonic = " ".join(["abandon"] * 11) + " about"
    for passphrase in ["", "TREZOR"]:
        rows = addresses_for(mnemonic, passphrase)
        print(f"== mnemonic=abandon*11+about passphrase={passphrase!r} ==")
        for label, r in rows.items():
            print(f"{label}: {r['path']} -> {r['address']}")
        print()
    sys.exit(0)
