# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A **Python 3.11+ / asyncio rewrite** of the classic shadowsocks SOCKS5 tunnel proxy.
The original `epoll`/`select` event loop, custom DNS resolver, Py2 compat shims, OTA,
`os.fork` workers, manager mode, daemonization, TCP fast-open, and tunnel mode have all
been removed. Two entry points: `sslocal` (local SOCKS5 proxy) and `ssserver`.

## Commands

```sh
pip install -e .              # install; registers `sslocal` and `ssserver` console scripts
python -m pytest              # run the unit suite (pure logic, no crypto libs needed)
python -m pytest tests/test_common.py::test_parse_header_ipv6   # single test
python -m compileall -q shadowsocks tests   # quick syntax/Py2-residue check
```

Run locally (needs a system crypto lib — see Crypto below):

```sh
ssserver -p 8388 -k password -m aes-256-cfb
sslocal -s 127.0.0.1 -p 8388 -k password -m aes-256-cfb -l 1080
# verify: curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

There is **no separate lint config**; keep imports clean (the rewrite was scrubbed of
unused imports) and match the existing style.

## Architecture

A single relay **class** (`TCPRelay` / `UDPRelay`) serves as *either* `sslocal` or
`ssserver`, selected by the `is_local` constructor flag. This is the central design fact:
the local and server roles are two branches of the same code path, mirror images of each
other in which direction gets encrypted.

- **`tcprelay.py`** — `asyncio.start_server`. Per connection:
  - **local**: SOCKS5 method negotiation + CONNECT request → `parse_header` the target →
    open a plaintext connection to the chosen ss-server → forward the encrypted ss-header →
    pipe.
  - **server**: read+decrypt until `parse_header` yields the destination → resolve (with
    `forbidden_ip` check) → `open_connection` to the real destination → pipe.
  - `_pipe` runs two `_copy` tasks (one per direction) and tears both down when either
    finishes. The per-direction `transform` is `crypt.encrypt` or `crypt.decrypt`; which is
    "up" vs "down" flips between local and server. A **fresh `Cryptor` per connection**
    (lazy IV handling lives in `Cryptor`).
- **`udprelay.py`** — `asyncio.DatagramProtocol`. One listening socket; per-client outbound
  endpoints tracked in an `LRUCache` keyed by `(client_addr, family)`. Uses the stateless
  `cryptor.encrypt_all`/`decrypt_all` (IV/salt per datagram), not the streaming `Cryptor`.
- **`dns.py`** — `AsyncDNSResolver` wraps `loop.getaddrinfo` with a TTL `LRUCache`; honors
  `prefer_ipv6`. Replaces the deleted hand-rolled resolver.
- **`cryptor.py`** — `Cryptor` is the stateful per-connection stream/AEAD wrapper (sends IV
  first, derives the decipher IV lazily from the first bytes). `method_supported` merges the
  `ciphers` dicts from every backend; `EVP_BytesToKey` derives keys (memoized in
  `cached_keys`).
- **`crypto/`** — `ctypes` backends loaded lazily on first cipher use: `openssl.py`,
  `sodium.py`, `mbedtls.py`, plus `aead.py` (chunked AEAD framing + nonce increment),
  `hkdf.py`, `rc4_md5.py`, `table.py` (pure-Python), `util.py` (library discovery).
- **`common.py`** — pure, dependency-light byte/address helpers: `parse_header`, `pack_addr`,
  `add_header`, `IPNetwork`, `inet_pton/ntop`, `to_bytes/to_str`. Intentionally importable in
  isolation so it can be unit-tested without crypto.
- **`shell.py`** — config/CLI/JSON parsing. `expand_port_password` turns
  `server_port`+`password` (or an explicit `port_password` map) into `{port: password}`,
  used by `server.py` to start one relay pair per port.
- **`local.py` / `server.py`** — thin `asyncio.run()` entry points with
  `loop.add_signal_handler` for graceful SIGINT/SIGTERM shutdown.

## Conventions that matter here

- **bytes vs str**: socket/crypto data is `bytes`; `parse_header` returns the address as
  `bytes`. Config/CLI values are `str` except `password`, which is `bytes`. Use
  `common.to_bytes`/`to_str` only at those boundaries — do not reintroduce blanket
  byte-conversion of JSON.
- **No Python 2 residue**: no `__future__` compat shims (only `from __future__ import
  annotations` is fine), no `compat_ord/chr`, no monkey-patched `inet_pton`. Index `bytes`
  for ints, slice for 1-byte `bytes`.
- A relay handler must never let an exception escape and kill the server — `_handle` catches
  broadly and always closes writers in `finally`.

## Crypto / testing constraints

- Real ciphers need a **system** OpenSSL / libsodium / mbedTLS (loaded via `ctypes`).
  OpenSSL 3.x has dropped some legacy stream ciphers (`rc4`, `bf-cfb`, …) — prefer
  `aes-256-cfb`/`aes-256-gcm` or libsodium for `chacha20-ietf-poly1305`.
- The **unit tests deliberately require no crypto library**: they cover `common`,
  `lru_cache` (expiry via an injected `_now` clock), `cryptor` (`EVP_BytesToKey` + the
  pure-Python `table` cipher), and `shell`. Keep new pure-logic tests in this lib-free tier;
  gate any backend-dependent test behind availability so the default run stays deterministic.
