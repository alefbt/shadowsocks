import hashlib
import os

from shadowsocks import cryptor
from shadowsocks.crypto import table


def _reference_evp_bytes_to_key(password, key_len, iv_len):
    """Independent re-implementation used as an oracle in the test."""
    m = b""
    prev = b""
    while len(m) < key_len + iv_len:
        prev = hashlib.md5(prev + password).digest()
        m += prev
    return m[:key_len], m[key_len:key_len + iv_len]


def test_evp_bytes_to_key_matches_reference():
    for pw in (b"foobar", b"hunter2", b"\x00\x01\x02"):
        for key_len, iv_len in ((16, 16), (32, 16), (24, 12)):
            key, iv = cryptor.EVP_BytesToKey(pw, key_len, iv_len)
            assert (key, iv) == _reference_evp_bytes_to_key(pw, key_len, iv_len)
            assert len(key) == key_len
            assert len(iv) == iv_len


def test_evp_bytes_to_key_is_deterministic_and_cached():
    a = cryptor.EVP_BytesToKey(b"determinism-pw", 32, 16)
    b = cryptor.EVP_BytesToKey(b"determinism-pw", 32, 16)
    assert a == b
    # the result is memoized in the module-level cache
    assert cryptor.cached_keys[(b"determinism-pw", 32, 16)] == a


def test_evp_bytes_to_key_accepts_str_password():
    assert cryptor.EVP_BytesToKey("password", 16, 16) == \
        cryptor.EVP_BytesToKey(b"password", 16, 16)


# --- table cipher (pure-Python, no system crypto lib) --------------------

def test_table_cipher_roundtrip():
    plain = os.urandom(4096)
    enc = table.TableCipher("table", b"secret", b"", 1)
    dec = table.TableCipher("table", b"secret", b"", 0)
    cipher = enc.encrypt(plain)
    assert cipher != plain
    assert dec.decrypt(cipher) == plain


def test_table_cipher_is_a_permutation():
    enc = table.TableCipher("table", b"secret", b"", 1)
    cipher = enc.encrypt(bytes(range(256)))
    # a substitution table maps the 256 distinct bytes to 256 distinct bytes
    assert sorted(cipher) == list(range(256))


def test_table_cipher_via_cryptor_dispatch():
    plain = b"hello world" * 100
    enc = cryptor.Cryptor(b"secret", "table")
    dec = cryptor.Cryptor(b"secret", "table")
    assert dec.decrypt(enc.encrypt(plain)) == plain


def test_unknown_method_raises():
    import pytest
    with pytest.raises(ValueError):
        cryptor.Cryptor(b"secret", "no-such-cipher")
