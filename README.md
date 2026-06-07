# shadowsocks (Python 3 / asyncio)

A modern **Python 3** rewrite of the classic
[shadowsocks](https://github.com/shadowsocks/shadowsocks) SOCKS5 tunnel proxy.

The original hand-rolled `epoll`/`select` event loop, custom non-blocking DNS
resolver, and Python 2 compatibility shims have been replaced with
**asyncio**, and the codebase is fully **type-hinted** and targets
**Python 3.11+**.

---

## Highlights

| Area        | Original                                   | This rewrite                                         |
|-------------|--------------------------------------------|------------------------------------------------------|
| Event loop  | custom `epoll`/`select` + `WAIT_STATUS` FSM | `asyncio`                                            |
| TCP relay   | manual fd state machine                    | `asyncio.start_server` / `open_connection` (Streams) |
| UDP relay   | manual fd registration                     | `asyncio.DatagramProtocol`                           |
| DNS         | hand-rolled non-blocking resolver          | `loop.getaddrinfo` + TTL `LRUCache`                  |
| Strings     | `compat_ord/chr`, `to_bytes/to_str` shims  | native `bytes`/`str`, `isinstance`, f-strings        |
| Typing      | none                                       | type hints throughout                                |

**Removed** legacy features (deprecated or out of scope): one-time-auth (OTA),
`os.fork` multi-process workers, manager mode, daemonization, TCP fast-open,
and tunnel mode.

---

## Requirements

- **Python 3.11 or newer**
- A system crypto library for real ciphers — one of:
  - **OpenSSL** (`aes-*-cfb`, `aes-*-ctr`, `aes-*-gcm`, …)
  - **libsodium** (`chacha20-ietf-poly1305`, `salsa20`, `chacha20`, …)
  - **mbedTLS** (`mbedtls:aes-*-gcm`, …)

The pure-Python `table` cipher needs no library (but is **insecure** — for
testing only).

---

## Install

```sh
git clone <this-repo>
cd shadowsocks
pip install -e .
```

This installs two console scripts: `ssserver` and `sslocal`.

---

## Usage

### Command line

Server:

```sh
ssserver -p 8388 -k password -m aes-256-gcm
```

Local SOCKS5 proxy:

```sh
sslocal -s SERVER_ADDR -p 8388 -k password -m aes-256-gcm -b 127.0.0.1 -l 1080
```

Then point any SOCKS5-aware client at `127.0.0.1:1080`:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

### Config file

Copy `config.json.example` to `config.json` and edit:

```json
{
    "server": "127.0.0.1",
    "server_port": 8388,
    "local_address": "127.0.0.1",
    "local_port": 1080,
    "password": "password",
    "timeout": 300,
    "method": "aes-256-gcm",
    "prefer_ipv6": false
}
```

```sh
ssserver -c config.json
sslocal  -c config.json
```

### Common options

```
-c CONFIG        path to a JSON config file
-s SERVER_ADDR   server address          (sslocal)
-p SERVER_PORT   server port             (default 8388)
-b LOCAL_ADDR    local bind address      (sslocal, default 127.0.0.1)
-l LOCAL_PORT    local SOCKS5 port       (sslocal, default 1080)
-k PASSWORD      password
-m METHOD        cipher (default aes-256-gcm)
-t TIMEOUT       idle timeout in seconds (default 300)
--forbidden-ip   comma-separated IP/CIDR list to reject (ssserver)
--prefer-ipv6    resolve IPv6 first      (ssserver)
--libopenssl / --libmbedtls / --libsodium    custom crypto lib paths
-v / -vv         verbose         -q / -qq   quieter
--version        print version   -h         help
```

A server can listen on multiple ports via `port_password`:

```json
{ "server": "0.0.0.0", "port_password": { "8388": "pw1", "8389": "pw2" } }
```

---

## Project layout

```
shadowsocks/
  common.py        byte/address helpers (parse_header, pack_addr, IPNetwork)
  cryptor.py       cipher dispatch + EVP_BytesToKey key derivation
  crypto/          ctypes backends: openssl, sodium, mbedtls, aead, hkdf,
                   rc4_md5, table, util
  dns.py           AsyncDNSResolver (getaddrinfo + LRU cache)
  lru_cache.py     time-based LRU cache
  shell.py         config / CLI / JSON parsing
  tcprelay.py      asyncio Streams TCP relay (SOCKS5 local + ss server)
  udprelay.py      asyncio DatagramProtocol UDP relay
  local.py         sslocal entry point (asyncio.run)
  server.py        ssserver entry point (asyncio.run)
tests/             pytest unit tests (pure logic, no crypto libs needed)
benchmarks/        crypto + cache micro-benchmarks (benchmark.py)
```

---

## Tests

The unit suite covers the pure logic and runs without any system crypto
library:

```sh
python -m pytest
```

It exercises `common` (header parsing, address packing, `IPNetwork`),
`lru_cache` (expiry with an injected clock, close callbacks), `cryptor`
(`EVP_BytesToKey` + the pure-Python `table` cipher round-trip), and `shell`
(config parsing and `port_password` expansion).

---

## Benchmarks

Reproduce with (needs a system crypto lib):

```sh
python3 benchmarks/benchmark.py
```

Numbers below are from `python 3.14 | macOS arm64 (Apple Silicon)`, single
core, best-of-3. They are **indicative** — throughput varies ±10% run to run
and depends heavily on your CPU's AES-NI / crypto library — so treat them as a
relative guide, not a guarantee.

### Cipher throughput (32 MiB streamed in 64 KiB chunks)

| Cipher                    | Encrypt (MB/s) | Round-trip (MB/s) | Notes                              |
|---------------------------|---------------:|------------------:|------------------------------------|
| `aes-256-ctr`             |         ~6 800 |            ~3 500 | unauthenticated stream             |
| `aes-256-cfb`             |         ~1 100 |              ~600 | unauthenticated stream             |
| `aes-128-gcm`             |           ~940 |              ~460 | **AEAD** (authenticated)           |
| `aes-256-gcm` *(default)* |           ~930 |              ~420 | **AEAD** (authenticated)           |
| `chacha20-ietf-poly1305`  |           ~485 |              ~245 | **AEAD**, libsodium; fast w/o AES-NI |

Round-trip = encrypt **and** decrypt over the same byte volume (≈2× the work of
encrypt-only). AEAD methods cost more than raw stream ciphers because they add a
per-chunk authentication tag and 16 KiB chunk framing — that overhead is the
price of integrity, and is the recommended trade-off (see Best practices).

### Optimization impact

| Optimization                          | Measurement                              | Result                          |
|---------------------------------------|------------------------------------------|---------------------------------|
| **O4** OpenSSL context recycling      | `aes-256-gcm` UDP roundtrips (1400 B)    | **+14–19%** (~25k → ~30k rt/s)  |
| **O2** LRUCache per-second visit dedup | 1,000,000 same-second `get`s             | bookkeeping entries **1,000,000 → ~1**; ~6 M gets/s |
| **O1** idle-timeout copy loop         | one timer per direction vs. per chunk    | removes per-chunk timer churn + correct idle teardown |
| **O3** 64 KiB read buffer             | halves `read`/loop iterations on bulk TCP | fewer syscalls per MiB          |

O4 matters most for **UDP** (a fresh cipher per datagram); it is a no-op cost
for TCP (one context per connection either way). O2 prevents the DNS and
UDP-client caches from accumulating one bookkeeping entry per access between the
300 s sweeps under sustained load.

---

## Best practices

### Security

- **Use an AEAD cipher.** Prefer `aes-256-gcm` (the default) or, on hardware
  without AES-NI, `chacha20-ietf-poly1305`. AEAD authenticates every chunk, so
  an active attacker cannot tamper with or probe the stream. The legacy
  `*-cfb`/`*-ofb`/`*-ctr` stream modes, `rc4`, `rc4-md5`, and `table` provide
  **no integrity** — `shell.check_config` warns when you select one. They remain
  available only for interop with old peers.
- **Wire-format note:** this build derives AEAD subkeys with **HKDF-SHA256** and
  defaults to `aes-256-gcm`. Both ends of a deployment must run this build —
  it is intentionally **not** wire-compatible with stock shadowsocks AEAD
  (HKDF-SHA1). Pin the same `-m` method on server and client.
- **Pick a strong, unique password.** Key derivation (`EVP_BytesToKey`) is a
  single, unsalted hash for protocol compatibility — it gives **no** brute-force
  resistance, so password strength is your only defense against offline guessing.
  Never ship the example `password`/`mypassword` (the server refuses to start).
- **Lock down `forbidden_ip` on the server.** It defaults to
  `127.0.0.0/8,::1/128` to block clients from reaching loopback; extend it with
  your private ranges (e.g. `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16`)
  to prevent the proxy from being used to reach internal services (SSRF).
- **Bind locally.** Keep `sslocal` on `127.0.0.1` (the default). Binding the
  local proxy to `0.0.0.0` exposes an open proxy — the config warns about this.

### Operational

- **Tune `timeout` to your traffic.** It is now a true **idle** timeout (a
  connection silent longer than `-t` seconds is torn down). Too low drops
  long-lived connections; too high lets dead ones linger. 300 s is a sane
  default; lower it on memory-constrained hosts.
- **Run multiple instances behind a supervisor.** This is a single asyncio
  process per invocation (the `os.fork`/manager machinery was removed). Use
  systemd / supervisord and listen on multiple ports via `port_password` to
  scale across cores.
- **Keep your crypto library current.** Cipher availability and speed come from
  the system OpenSSL / libsodium. OpenSSL 3.x has dropped several legacy stream
  ciphers — another reason to stay on AEAD.
- **Benchmark on your own hardware** before committing to a cipher; AES-NI
  presence flips the `aes-gcm` vs `chacha20` choice.

---

## Notes & caveats

- **Cipher availability depends on your system libraries.** OpenSSL 3.x has
  dropped/disabled several legacy stream ciphers (`rc4`, `bf-cfb`, `des-cfb`,
  …). Prefer the default `aes-256-gcm`, or a libsodium build for
  `chacha20-ietf-poly1305`.
- **Legacy/unauthenticated ciphers are insecure.** `table`, `rc4`, `rc4-md5`,
  and the `*-cfb`/`*-ofb`/`*-ctr` stream modes lack integrity protection;
  `shell.check_config` warns when any of them is selected. They are kept only
  for interoperability — see Best practices.
- Single asyncio process: run multiple instances behind your own supervisor
  (systemd, supervisord, …) if you need several workers — the original
  `os.fork`/manager machinery was intentionally removed.

---

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
