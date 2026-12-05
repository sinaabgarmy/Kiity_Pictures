#!/usr/bin/env python3
"""Independent replay of `bx seed -b 256` (CVE-2023-39910) for cross-checking
seedlab-zoo's Rust MtTimeGenerator.

Reproduces, from first principles:
  * std::mt19937 with scalar seed (init_genrand) — canonical MT19937
  * libstdc++ std::uniform_int_distribution<uint16_t>(0,255) downscaling with
    rejection (scaling = (2^32-1)//256, redraw while raw >= 256*scaling,
    return raw // scaling) — the exact per-byte draw used by
    libbitcoin pseudo_random::fill (pseudo_random.hpp:40-50)

Shares NO code with the Rust implementation. Run with -I.
"""
import sys

N, M = 624, 397
MATRIX_A, UPPER, LOWER = 0x9908B0DF, 0x80000000, 0x7FFFFFFF
SCALING = 0xFFFFFFFF // 256          # 16777215
PAST = 256 * SCALING                 # 4294967040


class Mt19937:
    def __init__(self, seed):
        self.mt = [0] * N
        self.mt[0] = seed & 0xFFFFFFFF
        for i in range(1, N):
            self.mt[i] = (1812433253 * (self.mt[i - 1] ^ (self.mt[i - 1] >> 30)) + i) & 0xFFFFFFFF
        self.index = N

    def next_u32(self):
        if self.index >= N:
            for i in range(N):
                y = (self.mt[i] & UPPER) | (self.mt[(i + 1) % N] & LOWER)
                nxt = self.mt[(i + M) % N] ^ (y >> 1) ^ (MATRIX_A if y & 1 else 0)
                self.mt[i] = nxt & 0xFFFFFFFF
            self.index = 0
        y = self.mt[self.index]
        self.index += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y ^= y >> 18
        return y & 0xFFFFFFFF

    def next_byte(self):
        # exact libstdc++ downscaling for uniform_int_distribution<uint16_t>(0,255)
        while True:
            raw = self.next_u32()
            if raw < PAST:
                return raw // SCALING


def bx_seed(clock_seed: int, nbytes: int = 32) -> bytes:
    e = Mt19937(clock_seed & 0xFFFFFFFF)
    return bytes(e.next_byte() for _ in range(nbytes))


if __name__ == '__main__':
    seed = int(sys.argv[1]) if len(sys.argv) > 1 else 5489
    nbytes = int(sys.argv[2]) if len(sys.argv) > 2 else 32
    print(bx_seed(seed, nbytes).hex())
