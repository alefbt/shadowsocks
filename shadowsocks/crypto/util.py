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

"""Helpers for locating and loading the system crypto shared libraries."""

from __future__ import annotations

import logging
import os
from typing import Optional, Sequence, Union


def find_library_nt(name: str) -> list[str]:
    # modified from ctypes.util: try every match because on Windows users may
    # have both 32bit and 64bit versions installed.
    import glob
    results = []
    for directory in os.environ["PATH"].split(os.pathsep):
        fname = os.path.join(directory, name)
        if os.path.isfile(fname):
            results.append(fname)
        if fname.lower().endswith(".dll"):
            continue
        fname += "*.dll"
        files = glob.glob(fname)
        if files:
            results.extend(files)
    return results


def load_library(path: str, search_symbol: str, library_name: str):
    from ctypes import CDLL
    try:
        lib = CDLL(path)
        if hasattr(lib, search_symbol):
            logging.info("loading %s from %s", library_name, path)
            return lib
        logging.warning("can't find symbol %s in %s", search_symbol, path)
    except Exception:
        pass
    return None


def find_library(possible_lib_names: Union[str, Sequence[str]],
                 search_symbol: str, library_name: str,
                 custom_path: Optional[str] = None):
    import ctypes.util

    if custom_path:
        return load_library(custom_path, search_symbol, library_name)

    paths: list[str] = []

    if isinstance(possible_lib_names, str):
        possible_lib_names = [possible_lib_names]

    lib_names: list[str] = []
    for lib_name in possible_lib_names:
        lib_names.append(lib_name)
        lib_names.append("lib" + lib_name)

    for name in lib_names:
        if os.name == "nt":
            paths.extend(find_library_nt(name))
        else:
            path = ctypes.util.find_library(name)
            if path:
                paths.append(path)

    if not paths:
        # find_library can fail (e.g. insufficient privileges); fall back to
        # globbing common locations.
        import glob
        for name in lib_names:
            patterns = [
                "/usr/local/lib*/lib%s.*" % name,
                "/usr/lib*/lib%s.*" % name,
                "/opt/homebrew/lib/lib%s.*" % name,
                "lib%s.*" % name,
                "%s.dll" % name,
            ]
            for pat in patterns:
                files = glob.glob(pat)
                if files:
                    paths.extend(files)
    for path in paths:
        lib = load_library(path, search_symbol, library_name)
        if lib:
            return lib
    return None


def parse_mode(cipher_name: str) -> Optional[str]:
    """Return the trailing mode of a cipher name, e.g. ``-gcm`` for aes-128-gcm."""
    hyphen = cipher_name.rfind("-")
    if hyphen > 0:
        return cipher_name[hyphen:]
    return None


def run_cipher(cipher, decipher) -> None:
    """Round-trip a large random buffer through a cipher/decipher pair."""
    from os import urandom
    import random

    block_size = 16384
    rounds = 1 * 1024
    plain = urandom(block_size * rounds)

    cipher_results = []
    pos = 0
    while pos < len(plain):
        length = random.randint(100, 32768)
        cipher_results.append(cipher.encrypt_once(plain[pos:pos + length]))
        pos += length

    plain_results = [decipher.decrypt_once(c) for c in cipher_results]
    assert b"".join(plain_results) == plain
