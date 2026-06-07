#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# Copyright 2025 shadowsocks contributors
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

"""Async DNS resolution.

A thin wrapper over :meth:`asyncio.AbstractEventLoop.getaddrinfo` with a small
TTL cache, replacing the legacy hand-rolled non-blocking resolver.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Tuple

from shadowsocks.common import to_str
from shadowsocks.lru_cache import LRUCache

CACHE_TTL = 300
# Failures are cached briefly so a bad host (e.g. a typo hammered by per-datagram
# UDP resolution) doesn't re-hit the resolver on every packet.
NEG_CACHE_TTL = 10

# (family, sockaddr) — sockaddr is (host, port) for v4 or (host, port, ...) v6
Resolved = Tuple[int, tuple]


class AsyncDNSResolver:
    def __init__(self, prefer_ipv6: bool = False, cache_ttl: int = CACHE_TTL,
                 neg_cache_ttl: int = NEG_CACHE_TTL):
        self._prefer_ipv6 = prefer_ipv6
        self._cache: LRUCache = LRUCache(timeout=cache_ttl)
        self._neg_cache: LRUCache = LRUCache(timeout=neg_cache_ttl)

    async def resolve(self, host, port: int) -> Resolved:
        """Resolve ``host`` to ``(family, sockaddr)``.

        Raises :class:`OSError` (``socket.gaierror``) if resolution fails.
        """
        host = to_str(host)
        cache_key = (host, port, self._prefer_ipv6)
        cached = self._cache.get(cache_key, None)
        if cached is not None:
            return cached
        if self._neg_cache.get(cache_key, None) is not None:
            raise socket.gaierror(f"no address found for {host} (cached)")

        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            self._neg_cache[cache_key] = True
            raise
        if not infos:
            self._neg_cache[cache_key] = True
            raise socket.gaierror(f"no address found for {host}")

        infos.sort(key=self._family_rank)
        family, _type, _proto, _canon, sockaddr = infos[0]
        result: Resolved = (family, sockaddr)
        self._cache[cache_key] = result
        return result

    def _family_rank(self, info) -> int:
        family = info[0]
        if self._prefer_ipv6:
            return 0 if family == socket.AF_INET6 else 1
        return 0 if family == socket.AF_INET else 1

    def sweep(self) -> None:
        self._cache.sweep()
        self._neg_cache.sweep()
