#!/usr/bin/env python3
#
# Copyright 2015 clowwindy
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

"""The legacy "table" cipher.

Pure-Python, depends on no system crypto library. It is *not* secure and is
kept only for compatibility; ``shell.check_config`` warns when it is selected.
"""

from __future__ import annotations

import hashlib
import struct

from shadowsocks.common import to_bytes

__all__ = ["ciphers"]

cached_tables: dict[bytes, list[bytes]] = {}


def get_table(key: bytes) -> list[bytes]:
    m = hashlib.md5()
    m.update(key)
    s = m.digest()
    a, b = struct.unpack("<QQ", s)
    identity = bytes.maketrans(b"", b"")
    table = [identity[i:i + 1] for i in range(len(identity))]
    for i in range(1, 1024):
        table.sort(key=lambda x: a % (x[0] + i))
    return table


def init_table(key: bytes) -> list[bytes]:
    key = to_bytes(key)
    if key not in cached_tables:
        encrypt_table = b"".join(get_table(key))
        decrypt_table = bytes.maketrans(encrypt_table, bytes.maketrans(b"", b""))
        cached_tables[key] = [encrypt_table, decrypt_table]
    return cached_tables[key]


class TableCipher:
    def __init__(self, cipher_name, key, iv, op, crypto_path=None):
        self._encrypt_table, self._decrypt_table = init_table(key)
        self._op = op
        self.encrypt = self.update
        self.decrypt = self.update
        self.encrypt_once = self.update
        self.decrypt_once = self.update

    def update(self, data: bytes) -> bytes:
        if self._op:
            return data.translate(self._encrypt_table)
        return data.translate(self._decrypt_table)


ciphers = {
    "table": (0, 0, TableCipher),
}
