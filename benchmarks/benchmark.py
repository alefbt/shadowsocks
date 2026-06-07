#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Micro-benchmarks for the shadowsocks crypto and cache hot paths.

Reproducible, dependency-light: needs only a system crypto lib (OpenSSL /
libsodium) for the cipher rows. Run with::

    python3 benchmarks/benchmark.py

Numbers are indicative (single core, warm cache) — use them to compare ciphers
and to validate the relay/cache optimizations, not as absolute guarantees.
"""

from __future__ import annotations

import os
import platform
import sys
from time import perf_counter

# allow running straight from the repo without an install
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shadowsocks import cryptor          # noqa: E402
from shadowsocks.crypto import openssl   # noqa: E402
from shadowsocks.lru_cache import LRUCache  # noqa: E402

PW = b"benchmark-password"
STREAM_CIPHERS = ["aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305",
                  "aes-256-cfb", "aes-256-ctr"]
UDP_CIPHER = "aes-256-gcm"   # OpenSSL-backed, so it exercises the ctx pool


def _available(method: str) -> bool:
    try:
        e = cryptor.Cryptor(PW, method)
        d = cryptor.Cryptor(PW, method)
        return d.decrypt(e.encrypt(b"x" * 64)) == b"x" * 64
    except Exception:
        return False


def best(fn, repeat=3):
    fn()  # warmup
    return min(fn() for _ in range(repeat))


def bench_stream(method: str, total: int, chunk: int):
    """Return (encrypt MB/s, encrypt+decrypt roundtrip MB/s)."""
    data = os.urandom(chunk)

    def enc_only():
        c = cryptor.Cryptor(PW, method)
        n = 0
        t0 = perf_counter()
        while n < total:
            c.encrypt(data)
            n += chunk
        return total / (perf_counter() - t0) / 1e6

    def roundtrip():
        e = cryptor.Cryptor(PW, method)
        d = cryptor.Cryptor(PW, method)
        n = 0
        t0 = perf_counter()
        while n < total:
            d.decrypt(e.encrypt(data))
            n += chunk
        return total / (perf_counter() - t0) / 1e6

    return best(enc_only), best(roundtrip)


def bench_udp(method: str, n: int, size: int):
    """Return stateless encrypt_all+decrypt_all roundtrips/sec."""
    payload = os.urandom(size)

    def run():
        t0 = perf_counter()
        for _ in range(n):
            ct = cryptor.encrypt_all(PW, method, payload)
            cryptor.decrypt_all(PW, method, ct)
        return n / (perf_counter() - t0)

    return best(run)


def bench_lru(n: int):
    """Return (get ops/sec, bookkeeping entries) for n same-second gets."""
    c = LRUCache(timeout=300)
    c["k"] = "v"

    def run():
        t0 = perf_counter()
        for _ in range(n):
            _ = c["k"]
        return n / (perf_counter() - t0)

    ops = best(run)
    return ops, len(c._last_visits)


def main():
    print("# Environment")
    print(f"python {platform.python_version()} | {platform.platform()}\n")

    total = 32 * 1024 * 1024   # 32 MiB streamed per cipher
    chunk = 64 * 1024          # matches tcprelay BUF_SIZE
    print(f"# Streaming throughput ({total // (1024 * 1024)} MiB, "
          f"{chunk // 1024} KiB chunks)")
    print(f"{'cipher':<26}{'encrypt MB/s':>14}{'roundtrip MB/s':>16}")
    for m in STREAM_CIPHERS:
        if not _available(m):
            print(f"{m:<26}{'(unavailable)':>30}")
            continue
        enc, rt = bench_stream(m, total, chunk)
        print(f"{m:<26}{enc:>14.0f}{rt:>16.0f}")
    print()

    print("# UDP stateless roundtrips (1400-byte datagrams)")
    n = 50_000
    on = bench_udp(UDP_CIPHER, n, 1400)
    openssl._CTX_POOL_MAX = 0           # disable O4 context recycling
    openssl._ctx_pool.clear()
    off = bench_udp(UDP_CIPHER, n, 1400)
    openssl._CTX_POOL_MAX = 64          # restore
    print(f"{UDP_CIPHER}: ctx-pool ON  {on:>9.0f} rt/s")
    print(f"{UDP_CIPHER}: ctx-pool OFF {off:>9.0f} rt/s")
    print(f"  -> pooling gain: {(on / off - 1) * 100:+.1f}%\n")

    print("# LRUCache access (O2: per-second visit dedup)")
    ops, entries = bench_lru(1_000_000)
    print(f"1,000,000 same-second gets: {ops / 1e6:.1f} M ops/s, "
          f"bookkeeping entries = {entries} (was ~1,000,000 before O2)")


if __name__ == "__main__":
    main()
