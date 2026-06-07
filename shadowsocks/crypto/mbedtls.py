#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Void Copyright NO ONE
#
# Void License
#
# The code belongs to no one. Do whatever you want.

from __future__ import annotations

from ctypes import (byref, c_char_p, c_int, c_size_t, c_void_p,
                    create_string_buffer)

from shadowsocks import common
from shadowsocks.crypto import util
from shadowsocks.crypto.aead import AeadCryptoBase

__all__ = ["ciphers"]

libmbedtls = None
loaded = False

buf = None
buf_size = 2048

CIPHER_ENC_UNCHANGED = -1

# sizeof(cipher_ctx_t) == 196 in libmbedtls; allocate with headroom.
CIPHER_CTX_SIZE = 256


def load_mbedtls(crypto_path=None):
    global loaded, libmbedtls, buf

    crypto_path = dict(crypto_path) if crypto_path else {}
    path = crypto_path.get("mbedtls", None)
    libmbedtls = util.find_library("mbedcrypto", "mbedtls_cipher_init",
                                   "libmbedcrypto", path)
    if libmbedtls is None:
        raise Exception(
            "libmbedcrypto(mbedtls) not found with path %s" % path)

    libmbedtls.mbedtls_cipher_init.restype = None
    libmbedtls.mbedtls_cipher_free.restype = None

    libmbedtls.mbedtls_cipher_info_from_string.restype = c_void_p
    libmbedtls.mbedtls_cipher_info_from_string.argtypes = (c_char_p,)

    libmbedtls.mbedtls_cipher_setup.restype = c_int
    libmbedtls.mbedtls_cipher_setup.argtypes = (c_void_p, c_void_p)

    libmbedtls.mbedtls_cipher_setkey.restype = c_int
    libmbedtls.mbedtls_cipher_setkey.argtypes = (
        c_void_p, c_char_p, c_int, c_int)

    libmbedtls.mbedtls_cipher_set_iv.restype = c_int
    libmbedtls.mbedtls_cipher_set_iv.argtypes = (c_void_p, c_char_p, c_size_t)

    libmbedtls.mbedtls_cipher_reset.restype = c_int
    libmbedtls.mbedtls_cipher_reset.argtypes = (c_void_p,)

    if hasattr(libmbedtls, "mbedtls_cipher_update_ad"):
        libmbedtls.mbedtls_cipher_update_ad.restype = c_int
        libmbedtls.mbedtls_cipher_update_ad.argtypes = (
            c_void_p, c_char_p, c_size_t)

    libmbedtls.mbedtls_cipher_update.restype = c_int
    libmbedtls.mbedtls_cipher_update.argtypes = (
        c_void_p, c_char_p, c_size_t, c_void_p, c_void_p)

    libmbedtls.mbedtls_cipher_finish.restype = c_int
    libmbedtls.mbedtls_cipher_finish.argtypes = (c_void_p, c_void_p, c_void_p)

    if hasattr(libmbedtls, "mbedtls_cipher_write_tag"):
        libmbedtls.mbedtls_cipher_write_tag.restype = c_int
        libmbedtls.mbedtls_cipher_write_tag.argtypes = (
            c_void_p, c_void_p, c_size_t)
        libmbedtls.mbedtls_cipher_check_tag.restype = c_int
        libmbedtls.mbedtls_cipher_check_tag.argtypes = (
            c_void_p, c_char_p, c_size_t)

    libmbedtls.mbedtls_cipher_crypt.restype = c_int
    libmbedtls.mbedtls_cipher_crypt.argtypes = (
        c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_void_p, c_void_p)

    if hasattr(libmbedtls, "mbedtls_cipher_auth_encrypt"):
        libmbedtls.mbedtls_cipher_auth_encrypt.restype = c_int
        libmbedtls.mbedtls_cipher_auth_encrypt.argtypes = (
            c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_char_p,
            c_size_t, c_void_p, c_void_p, c_void_p, c_size_t)
        libmbedtls.mbedtls_cipher_auth_decrypt.restype = c_int
        libmbedtls.mbedtls_cipher_auth_decrypt.argtypes = (
            c_void_p, c_char_p, c_size_t, c_char_p, c_size_t, c_char_p,
            c_size_t, c_void_p, c_void_p, c_char_p, c_size_t)

    buf = create_string_buffer(buf_size)
    loaded = True


class MbedTLSCryptoBase:
    """MbedTLS crypto base class."""

    def __init__(self, cipher_name, crypto_path=None):
        self._ctx = create_string_buffer(b"\0" * CIPHER_CTX_SIZE)
        self._cipher = None
        if not loaded:
            load_mbedtls(crypto_path)
        cipher_name = common.to_bytes(cipher_name.upper())
        cipher = libmbedtls.mbedtls_cipher_info_from_string(cipher_name)
        if not cipher:
            raise Exception("cipher %s not found in libmbedtls" % cipher_name)
        libmbedtls.mbedtls_cipher_init(byref(self._ctx))
        if libmbedtls.mbedtls_cipher_setup(byref(self._ctx), cipher):
            raise Exception("can not setup cipher")
        self._cipher = cipher

        self.encrypt_once = self.update
        self.decrypt_once = self.update

    def update(self, data: bytes) -> bytes:
        global buf_size, buf
        cipher_out_len = c_size_t(0)
        length = len(data)
        if buf_size < length:
            buf_size = length * 2
            buf = create_string_buffer(buf_size)
        libmbedtls.mbedtls_cipher_update(
            byref(self._ctx), c_char_p(data), c_size_t(length),
            byref(buf), byref(cipher_out_len))
        return buf.raw[:cipher_out_len.value]

    def __del__(self):
        self.clean()

    def clean(self):
        if self._ctx:
            libmbedtls.mbedtls_cipher_free(byref(self._ctx))


class MbedTLSAeadCrypto(MbedTLSCryptoBase, AeadCryptoBase):
    """MbedTLS AEAD mode: gcm."""

    def __init__(self, cipher_name, key, iv, op, crypto_path=None):
        if cipher_name.startswith("mbedtls:"):
            cipher_name = cipher_name[len("mbedtls:"):]
        MbedTLSCryptoBase.__init__(self, cipher_name, crypto_path)
        AeadCryptoBase.__init__(self, cipher_name, key, iv, op, crypto_path)

        r = libmbedtls.mbedtls_cipher_setkey(
            byref(self._ctx), c_char_p(self._skey), c_int(len(key) * 8),
            c_int(op))
        if r:
            self.clean()
            raise Exception("can not initialize cipher context")

        r = libmbedtls.mbedtls_cipher_reset(byref(self._ctx))
        if r:
            self.clean()
            raise Exception("can not finish preparation of mbed TLS "
                            "cipher context")

    def cipher_ctx_init(self):
        AeadCryptoBase.nonce_increment(self)

    def set_tag(self, tag):
        r = libmbedtls.mbedtls_cipher_check_tag(
            byref(self._ctx), c_char_p(tag), c_size_t(self._tlen))
        if not r:
            raise Exception("Set tag failed")

    def get_tag(self):
        tag_buf = create_string_buffer(self._tlen)
        r = libmbedtls.mbedtls_cipher_write_tag(
            byref(self._ctx), byref(tag_buf), c_size_t(self._tlen))
        if not r:
            raise Exception("Get tag failed")
        return tag_buf.raw[:self._tlen]

    def final(self):
        global buf_size, buf
        cipher_out_len = c_size_t(0)
        r = libmbedtls.mbedtls_cipher_finish(
            byref(self._ctx), byref(buf), byref(cipher_out_len))
        if not r:
            raise Exception("Finalize cipher failed")
        return buf.raw[:cipher_out_len.value]

    def aead_encrypt(self, data):
        global buf_size, buf
        plen = len(data)
        if buf_size < plen + self._tlen:
            buf_size = (plen + self._tlen) * 2
            buf = create_string_buffer(buf_size)
        cipher_out_len = c_size_t(0)
        tag_buf = create_string_buffer(self._tlen)
        r = libmbedtls.mbedtls_cipher_auth_encrypt(
            byref(self._ctx),
            c_char_p(self._nonce.raw), c_size_t(self._nlen),
            None, c_size_t(0),
            c_char_p(data), c_size_t(plen),
            byref(buf), byref(cipher_out_len),
            byref(tag_buf), c_size_t(self._tlen))
        if r:
            raise Exception("AEAD encrypt failed {0:#x}".format(r))
        if cipher_out_len.value != plen:
            raise Exception("AEAD encrypt length mismatch: %d != %d"
                            % (cipher_out_len.value, plen))
        self.cipher_ctx_init()
        return buf.raw[:cipher_out_len.value] + tag_buf.raw[:self._tlen]

    def aead_decrypt(self, data):
        global buf_size, buf
        cipher_out_len = c_size_t(0)
        plen = len(data) - self._tlen
        if buf_size < plen:
            buf_size = plen * 2
            buf = create_string_buffer(buf_size)
        tag = data[plen:]
        r = libmbedtls.mbedtls_cipher_auth_decrypt(
            byref(self._ctx),
            c_char_p(self._nonce.raw), c_size_t(self._nlen),
            None, c_size_t(0),
            c_char_p(data), c_size_t(plen),
            byref(buf), byref(cipher_out_len),
            c_char_p(tag), c_size_t(self._tlen))
        if r:
            raise Exception("AEAD decrypt failed {0:#x}".format(r))
        self.cipher_ctx_init()
        return buf.raw[:cipher_out_len.value]


class MbedTLSStreamCrypto(MbedTLSCryptoBase):
    """Crypto for stream modes: cfb, ctr."""

    def __init__(self, cipher_name, key, iv, op, crypto_path=None):
        if cipher_name.startswith("mbedtls:"):
            cipher_name = cipher_name[len("mbedtls:"):]
        MbedTLSCryptoBase.__init__(self, cipher_name, crypto_path)
        r = libmbedtls.mbedtls_cipher_setkey(
            byref(self._ctx), c_char_p(key), c_int(len(key) * 8), c_int(op))
        if r:
            self.clean()
            raise Exception("can not set cipher key")
        r = libmbedtls.mbedtls_cipher_set_iv(
            byref(self._ctx), c_char_p(iv), c_size_t(len(iv)))
        if r:
            self.clean()
            raise Exception("can not set cipher iv")
        r = libmbedtls.mbedtls_cipher_reset(byref(self._ctx))
        if r:
            self.clean()
            raise Exception("can not reset cipher")

        self.encrypt = self.update
        self.decrypt = self.update


ciphers = {
    "mbedtls:aes-128-cfb128": (16, 16, MbedTLSStreamCrypto),
    "mbedtls:aes-192-cfb128": (24, 16, MbedTLSStreamCrypto),
    "mbedtls:aes-256-cfb128": (32, 16, MbedTLSStreamCrypto),
    "mbedtls:aes-128-ctr": (16, 16, MbedTLSStreamCrypto),
    "mbedtls:aes-192-ctr": (24, 16, MbedTLSStreamCrypto),
    "mbedtls:aes-256-ctr": (32, 16, MbedTLSStreamCrypto),
    "mbedtls:camellia-128-cfb128": (16, 16, MbedTLSStreamCrypto),
    "mbedtls:camellia-192-cfb128": (24, 16, MbedTLSStreamCrypto),
    "mbedtls:camellia-256-cfb128": (32, 16, MbedTLSStreamCrypto),
    # AEAD: iv_len = salt_len = key_len
    "mbedtls:aes-128-gcm": (16, 16, MbedTLSAeadCrypto),
    "mbedtls:aes-192-gcm": (24, 24, MbedTLSAeadCrypto),
    "mbedtls:aes-256-gcm": (32, 32, MbedTLSAeadCrypto),
}
