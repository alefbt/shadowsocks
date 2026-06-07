#!/usr/bin/env python3
#
# Copyright 2012-2015 clowwindy
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from __future__ import annotations

import hashlib
import logging
import os
from typing import Optional

from shadowsocks import common
from shadowsocks.crypto import mbedtls, openssl, rc4_md5, sodium, table

CIPHER_ENC_ENCRYPTION = 1
CIPHER_ENC_DECRYPTION = 0

METHOD_INFO_KEY_LEN = 0
METHOD_INFO_IV_LEN = 1
METHOD_INFO_CRYPTO = 2

method_supported: dict = {}
method_supported.update(rc4_md5.ciphers)
method_supported.update(openssl.ciphers)
method_supported.update(mbedtls.ciphers)
method_supported.update(sodium.ciphers)
method_supported.update(table.ciphers)


def random_string(length: int) -> bytes:
    return os.urandom(length)


cached_keys: dict = {}


def try_cipher(key, method=None, crypto_path=None) -> None:
    Cryptor(key, method, crypto_path)


def EVP_BytesToKey(password: bytes, key_len: int, iv_len: int):
    """Derive (key, iv) the same way OpenSSL's EVP_BytesToKey does (count=1).

    This matches the node.js implementation so keys are interoperable.
    """
    password = common.to_bytes(password)
    cache_key = (password, key_len, iv_len)
    r = cached_keys.get(cache_key, None)
    if r:
        return r
    m = []
    i = 0
    while len(b"".join(m)) < (key_len + iv_len):
        md5 = hashlib.md5()
        data = password
        if i > 0:
            data = m[i - 1] + password
        md5.update(data)
        m.append(md5.digest())
        i += 1
    ms = b"".join(m)
    key = ms[:key_len]
    iv = ms[key_len:key_len + iv_len]
    cached_keys[cache_key] = (key, iv)
    return key, iv


class Cryptor:
    def __init__(self, password, method: str, crypto_path: Optional[dict] = None):
        """Stateful per-connection stream/AEAD crypto wrapper.

        :param password: cipher password (bytes or str)
        :param method: cipher name, e.g. ``aes-256-cfb``
        :param crypto_path: optional ``{'openssl': path, ...}`` overrides
        """
        self.password = password
        self.key = None
        self.method = method
        self.iv_sent = False
        self.cipher_iv = b""
        self.decipher = None
        self.decipher_iv = None
        self.crypto_path = crypto_path
        method = method.lower()
        self._method_info = Cryptor.get_method_info(method)
        if not self._method_info:
            logging.error("method %s not supported", method)
            raise ValueError(f"method {method} not supported")
        self.cipher = self.get_cipher(
            password, method, CIPHER_ENC_ENCRYPTION,
            random_string(self._method_info[METHOD_INFO_IV_LEN]))

    @staticmethod
    def get_method_info(method: str):
        return method_supported.get(method.lower())

    def iv_len(self) -> int:
        return len(self.cipher_iv)

    def get_cipher(self, password, method, op, iv):
        password = common.to_bytes(password)
        m = self._method_info
        if m[METHOD_INFO_KEY_LEN] > 0:
            key, _ = EVP_BytesToKey(password, m[METHOD_INFO_KEY_LEN],
                                    m[METHOD_INFO_IV_LEN])
        else:
            # key_length == 0 indicates we should use the password directly
            key, iv = password, b""
        self.key = key
        iv = iv[:m[METHOD_INFO_IV_LEN]]
        if op == CIPHER_ENC_ENCRYPTION:
            self.cipher_iv = iv
        return m[METHOD_INFO_CRYPTO](method, key, iv, op, self.crypto_path)

    def encrypt(self, buf: bytes) -> bytes:
        if len(buf) == 0:
            return buf
        if self.iv_sent:
            return self.cipher.encrypt(buf)
        self.iv_sent = True
        return self.cipher_iv + self.cipher.encrypt(buf)

    def decrypt(self, buf: bytes) -> bytes:
        if len(buf) == 0:
            return buf
        if self.decipher is None:
            decipher_iv_len = self._method_info[METHOD_INFO_IV_LEN]
            decipher_iv = buf[:decipher_iv_len]
            self.decipher_iv = decipher_iv
            self.decipher = self.get_cipher(
                self.password, self.method, CIPHER_ENC_DECRYPTION, decipher_iv)
            buf = buf[decipher_iv_len:]
            if len(buf) == 0:
                return buf
        return self.decipher.decrypt(buf)


def gen_key_iv(password, method: str):
    method = method.lower()
    key_len, iv_len, m = method_supported[method]
    if key_len > 0:
        key, _ = EVP_BytesToKey(password, key_len, iv_len)
    else:
        key = common.to_bytes(password)
    iv = random_string(iv_len)
    return key, iv, m


def encrypt_all_m(key, iv, m, method, data, crypto_path=None) -> bytes:
    cipher = m(method, key, iv, CIPHER_ENC_ENCRYPTION, crypto_path)
    return b"".join((iv, cipher.encrypt_once(data)))


def decrypt_all(password, method, data, crypto_path=None):
    method = method.lower()
    key, iv, m = gen_key_iv(password, method)
    iv = data[:len(iv)]
    data = data[len(iv):]
    cipher = m(method, key, iv, CIPHER_ENC_DECRYPTION, crypto_path)
    return cipher.decrypt_once(data), key, iv


def encrypt_all(password, method, data, crypto_path=None) -> bytes:
    method = method.lower()
    key, iv, m = gen_key_iv(password, method)
    cipher = m(method, key, iv, CIPHER_ENC_ENCRYPTION, crypto_path)
    return b"".join((iv, cipher.encrypt_once(data)))
