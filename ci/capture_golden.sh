#!/usr/bin/env bash
# ci/capture_golden.sh — capture the REAL golden fixture from a pinned vulnerable build.
#
# This is the step that makes the zoo scientifically grounded. It builds
# libbitcoin-explorer 3.2.0 in a pinned container, fakes the clock to unix time
# 0, runs `bx seed -b 256`, and writes contracts/golden/bx_seed_t0.bin.
# Until this has run, the zoo's replay is verified only by cross-implementation
# agreement (Rust <-> scripts/replay_bx_seed.py).
#
# Requirements: docker (or podman), ~30 min build time.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SEED_TIME=0
BX_VERSION=3.2.0
OUT="contracts/golden/bx_seed_t0.bin"

docker build -t seedlab/bx-capture:"$BX_VERSION" - <<'EOF'
FROM debian:bullseye@sha256:acb1927d3eee3f7ca276c7a11a6f78b04d183de0574308bb52ebb0eb5f7d4b6c
# NOTE: pin digest to a bullseye image you have verified; rebuilds of this
# Dockerfile must be reproducible. Build steps follow the upstream README:
#   apt-get install build-essential libtool autoconf libboost-all-dev
#   git clone --branch v3.2.0 https://github.com/libbitcoin/libbitcoin-explorer
#   ./install.sh
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git curl libboost-all-dev libseccomp-dev pkg-config && \
    rm -rf /var/lib/apt/lists/*
EOF

echo "NOTE: the container build above is a scaffold. Complete the libbitcoin"
echo "build steps, then capture with libfaketime:"
echo "  docker run seedlab/bx-capture:$BX_VERSION bash -lc '"
echo "    git clone --depth 1 --branch v$BX_VERSION https://github.com/libbitcoin/libbitcoin-explorer &&"
echo "    cd libbitcoin-explorer && ./install.sh &&"
echo "    faketime \"@1970-01-01 00:00:00\" bx seed -b 256 > /tmp/seed.hex'"
echo "  docker cp <container>:/tmp/seed.hex $ROOT/seed.hex"
echo "Then decode and write:"
echo "  python3 -c \"import binascii,pathlib; h=open('$ROOT/seed.hex').read().strip(); pathlib.Path('$OUT').write_bytes(binascii.unhexlify(h))\""
echo
echo "After $OUT exists: cargo test -p seedlab-zoo golden_system_time_zero must pass,"
echo "then pin the vulnerable-line commit sha into ZooEntry.verified_commit."
exit 1   # do not claim success until a real capture has happened
