#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright 2013-2015 clowwindy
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

"""Pure byte/address helpers shared across the proxy.

This module is import-light on purpose: it has no dependency on the crypto
backends or asyncio, so it can be unit-tested in isolation.
"""

from __future__ import annotations

import logging
import socket
import struct
from typing import Iterable, Union

BytesLike = Union[bytes, bytearray, str]


def to_bytes(s: BytesLike) -> bytes:
    """Coerce ``str`` to UTF-8 ``bytes``; pass ``bytes`` through unchanged."""
    if isinstance(s, str):
        return s.encode("utf-8")
    if isinstance(s, bytearray):
        return bytes(s)
    return s


def to_str(s: BytesLike) -> str:
    """Coerce ``bytes`` to ``str``; pass ``str`` through unchanged."""
    if isinstance(s, (bytes, bytearray)):
        return bytes(s).decode("utf-8")
    return s


def inet_pton(family: int, addr: BytesLike) -> bytes:
    """Thin wrapper over :func:`socket.inet_pton` accepting bytes or str."""
    return socket.inet_pton(family, to_str(addr))


def inet_ntop(family: int, packed: bytes) -> bytes:
    """Thin wrapper over :func:`socket.inet_ntop` that returns bytes."""
    return to_bytes(socket.inet_ntop(family, packed))


def is_ip(address: BytesLike) -> Union[int, bool]:
    """Return the address family if ``address`` is an IP literal, else False."""
    address = to_str(address)
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, address)
            return family
        except (TypeError, ValueError, OSError):
            pass
    return False


ADDRTYPE_IPV4 = 0x01
ADDRTYPE_IPV6 = 0x04
ADDRTYPE_HOST = 0x03
ADDRTYPE_MASK = 0xF


def pack_addr(address: BytesLike) -> bytes:
    """Encode a destination address into the shadowsocks ATYP+addr format."""
    address_str = to_str(address)
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            r = socket.inet_pton(family, address_str)
            if family == socket.AF_INET6:
                return b"\x04" + r
            return b"\x01" + r
        except (TypeError, ValueError, OSError):
            pass
    host = to_bytes(address)
    if len(host) > 255:
        host = host[:255]  # TODO: hostnames longer than 255 are invalid anyway
    return b"\x03" + bytes([len(host)]) + host


def add_header(address: BytesLike, port: int, data: bytes = b"") -> bytes:
    """Prepend a shadowsocks request header (ATYP+addr+port) to ``data``."""
    return pack_addr(address) + struct.pack(">H", port) + data


def parse_header(data: bytes):
    """Parse a shadowsocks request header.

    Returns ``(addrtype, dest_addr_bytes, dest_port, header_length)`` or
    ``None`` if the header is malformed/too short.
    """
    if len(data) < 1:
        return None
    addrtype = data[0]
    dest_addr = None
    dest_port = None
    header_length = 0
    masked = addrtype & ADDRTYPE_MASK
    if masked == ADDRTYPE_IPV4:
        if len(data) >= 7:
            dest_addr = socket.inet_ntoa(data[1:5])
            dest_port = struct.unpack(">H", data[5:7])[0]
            header_length = 7
        else:
            logging.warning("header is too short")
    elif masked == ADDRTYPE_HOST:
        if len(data) > 2:
            addrlen = data[1]
            if addrlen == 0:
                logging.warning("zero-length hostname in header")
            elif len(data) >= 4 + addrlen:
                dest_addr = data[2:2 + addrlen]
                dest_port = struct.unpack(
                    ">H", data[2 + addrlen:4 + addrlen])[0]
                header_length = 4 + addrlen
            else:
                logging.warning("header is too short")
        else:
            logging.warning("header is too short")
    elif masked == ADDRTYPE_IPV6:
        if len(data) >= 19:
            dest_addr = socket.inet_ntop(socket.AF_INET6, data[1:17])
            dest_port = struct.unpack(">H", data[17:19])[0]
            header_length = 19
        else:
            logging.warning("header is too short")
    else:
        logging.warning(
            "unsupported addrtype %d, maybe wrong password or "
            "encryption method", addrtype)
    if dest_addr is None:
        return None
    return addrtype, to_bytes(dest_addr), dest_port, header_length


class IPNetwork:
    """A set of CIDR networks supporting ``addr in network`` membership."""

    ADDRLENGTH = {socket.AF_INET: 32, socket.AF_INET6: 128, False: 0}

    def __init__(self, addrs: Union[str, Iterable[str]]):
        self._network_list_v4: list[tuple[int, int]] = []
        self._network_list_v6: list[tuple[int, int]] = []
        if isinstance(addrs, str):
            addrs = addrs.split(",")
        for addr in addrs:
            self.add_network(addr)

    def add_network(self, addr: str) -> None:
        if addr == "":
            return
        block = addr.split("/")
        addr_family = is_ip(block[0])
        addr_len = IPNetwork.ADDRLENGTH[addr_family]
        if addr_family is socket.AF_INET:
            ip, = struct.unpack("!I", socket.inet_aton(block[0]))
        elif addr_family is socket.AF_INET6:
            hi, lo = struct.unpack("!QQ", inet_pton(addr_family, block[0]))
            ip = (hi << 64) | lo
        else:
            raise ValueError(f"Not a valid CIDR notation: {addr}")
        if len(block) == 1:
            prefix_size = 0
            while (ip & 1) == 0 and ip != 0:
                ip >>= 1
                prefix_size += 1
            logging.warning(
                "You didn't specify CIDR routing prefix size for %s, "
                "implicit treated as %s/%d", addr, addr, addr_len)
        elif block[1].isdigit() and int(block[1]) <= addr_len:
            prefix_size = addr_len - int(block[1])
            ip >>= prefix_size
        else:
            raise ValueError(f"Not a valid CIDR notation: {addr}")
        if addr_family is socket.AF_INET:
            self._network_list_v4.append((ip, prefix_size))
        else:
            self._network_list_v6.append((ip, prefix_size))

    def __contains__(self, addr: BytesLike) -> bool:
        addr = to_str(addr)
        addr_family = is_ip(addr)
        if addr_family is socket.AF_INET:
            ip, = struct.unpack("!I", socket.inet_aton(addr))
            return any(n == ip >> ps for n, ps in self._network_list_v4)
        elif addr_family is socket.AF_INET6:
            hi, lo = struct.unpack("!QQ", inet_pton(addr_family, addr))
            ip = (hi << 64) | lo
            return any(n == ip >> ps for n, ps in self._network_list_v6)
        return False
