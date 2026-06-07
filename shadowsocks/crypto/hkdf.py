#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Void Copyright NO ONE
#
# Void License
#
# The code belongs to no one. Do whatever you want.
#
# HKDF for AEAD ciphers
#

from __future__ import annotations

import hashlib
import hmac


def hkdf_extract(salt, input_key_material, algorithm=hashlib.sha256) -> bytes:
    """Extract a pseudorandom key from ``input_key_material`` and ``salt``."""
    hash_len = algorithm().digest_size
    if not salt:
        salt = bytes(hash_len)
    return hmac.new(bytes(salt), bytes(input_key_material), algorithm).digest()


def hkdf_expand(pseudo_random_key, info=b"", length=32,
                algorithm=hashlib.sha256) -> bytes:
    """Expand ``pseudo_random_key`` + ``info`` into a key of ``length`` bytes."""
    hash_len = algorithm().digest_size
    length = int(length)
    if length > 255 * hash_len:
        raise ValueError(
            "Cannot expand to more than 255 * %d = %d bytes using the "
            "specified hash function" % (hash_len, 255 * hash_len))
    blocks_needed = length // hash_len + (0 if length % hash_len == 0 else 1)
    okm = b""
    output_block = b""
    for counter in range(blocks_needed):
        output_block = hmac.new(
            pseudo_random_key,
            output_block + info + bytes((counter + 1,)),
            algorithm,
        ).digest()
        okm += output_block
    return okm[:length]


class Hkdf:
    """Wrapper class for HKDF extract and expand functions."""

    def __init__(self, salt, input_key_material, algorithm=hashlib.sha256):
        self._hash = algorithm
        self._prk = hkdf_extract(salt, input_key_material, self._hash)

    def expand(self, info, length: int = 32) -> bytes:
        return hkdf_expand(self._prk, info, length, self._hash)
