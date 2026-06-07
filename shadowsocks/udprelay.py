#!/usr/bin/env python3
# -*- coding: utf-8 -*-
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

# SOCKS5 UDP Request/Response
# +----+------+------+----------+----------+----------+
# |RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
# +----+------+------+----------+----------+----------+
# | 2  |  1   |  1   | Variable |    2     | Variable |
# +----+------+------+----------+----------+----------+
#
# shadowsocks UDP (before encryption) is the ATYP..DATA portion above; after
# encryption it is [IV/salt][payload].

from __future__ import annotations

import asyncio
import logging
import random
import socket
import struct
from typing import Optional

from shadowsocks import cryptor
from shadowsocks.common import pack_addr, parse_header, to_str
from shadowsocks.dns import AsyncDNSResolver
from shadowsocks.lru_cache import LRUCache

BUF_SIZE = 65536

# Upper bound on datagrams being processed concurrently. Excess datagrams are
# dropped (UDP is lossy anyway) rather than queued, capping memory/task growth
# under a flood.
MAX_INFLIGHT = 2048


class _ServerProtocol(asyncio.DatagramProtocol):
    """Listening socket: receives client packets."""

    def __init__(self, relay: "UDPRelay"):
        self._relay = relay

    def connection_made(self, transport):
        self._relay._server_transport = transport

    def datagram_received(self, data, addr):
        self._relay._spawn(self._relay._on_server_datagram(data, addr))


class _ClientProtocol(asyncio.DatagramProtocol):
    """Per-client outbound socket: receives replies from upstream."""

    def __init__(self, relay: "UDPRelay", client_addr):
        self._relay = relay
        self._client_addr = client_addr
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, from_addr):
        self._relay._spawn(
            self._relay._on_client_datagram(self._client_addr, data,
                                            from_addr))

    def close(self):
        if self.transport is not None:
            self.transport.close()


class UDPRelay:
    def __init__(self, config: dict, dns_resolver: AsyncDNSResolver,
                 is_local: bool, stat_callback=None):
        self._config = config
        self._dns_resolver = dns_resolver
        self._is_local = is_local
        self._stat_callback = stat_callback
        self._password = config["password"]
        self._method = config["method"]
        self._crypto_path = config.get("crypto_path")
        self._timeout = config["timeout"]
        self._forbidden_iplist = config.get("forbidden_ip")

        if is_local:
            self._listen_addr = config["local_address"]
            self._listen_port = config["local_port"]
        else:
            self._listen_addr = config["server"]
            self._listen_port = config["server_port"]

        self._server_transport: Optional[asyncio.DatagramTransport] = None
        self._clients: LRUCache = LRUCache(
            timeout=self._timeout, close_callback=lambda ep: ep.close())
        self._sweeper: Optional[asyncio.Task] = None
        self._tasks: set = set()
        self._sem = asyncio.Semaphore(MAX_INFLIGHT)

    def _spawn(self, coro) -> None:
        """Run ``coro`` as a tracked task so exceptions aren't swallowed."""
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._on_task_done)

    def _on_task_done(self, task: asyncio.Task) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logging.debug("UDP task error: %s", exc)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(
            lambda: _ServerProtocol(self),
            local_addr=(self._listen_addr, self._listen_port))
        self._sweeper = asyncio.create_task(self._sweep_loop())

    def close(self) -> None:
        if self._server_transport is not None:
            self._server_transport.close()
        if self._sweeper is not None:
            self._sweeper.cancel()
        for task in list(self._tasks):
            task.cancel()
        for ep in list(self._clients.values()):
            ep.close()

    async def _sweep_loop(self) -> None:
        try:
            while True:
                await asyncio.sleep(self._timeout)
                self._clients.sweep()
                self._dns_resolver.sweep()
        except asyncio.CancelledError:
            pass

    def _get_a_server(self):
        server = self._config["server"]
        server_port = self._config["server_port"]
        if isinstance(server_port, list):
            server_port = random.choice(server_port)
        if isinstance(server, list):
            server = random.choice(server)
        return to_str(server), int(server_port)

    async def _get_client(self, client_addr, family: int) -> _ClientProtocol:
        key = (client_addr, family)
        ep = self._clients.get(key, None)
        if ep is not None:
            return ep
        loop = asyncio.get_running_loop()
        local = ("::", 0) if family == socket.AF_INET6 else ("0.0.0.0", 0)
        _transport, ep = await loop.create_datagram_endpoint(
            lambda: _ClientProtocol(self, client_addr), local_addr=local)
        self._clients[key] = ep
        return ep

    async def _on_server_datagram(self, data: bytes, client_addr) -> None:
        if self._sem.locked():
            logging.debug("UDP in-flight cap reached, dropping datagram")
            return
        if self._stat_callback:
            self._stat_callback(self._listen_port, len(data))
        async with self._sem:
            await self._process_server_datagram(data, client_addr)

    async def _process_server_datagram(self, data: bytes, client_addr) -> None:
        try:
            if self._is_local:
                if len(data) < 3:
                    return
                if data[2] != 0:
                    logging.warning("UDP drop a message since frag is not 0")
                    return
                payload = data[3:]  # ATYP+addr+port+DATA (ss request format)
                dest_host, dest_port = self._get_a_server()
                out = cryptor.encrypt_all(self._password, self._method,
                                          payload, self._crypto_path)
            else:
                try:
                    plain, _key, _iv = cryptor.decrypt_all(
                        self._password, self._method, data, self._crypto_path)
                except Exception:
                    logging.debug("UDP decrypt failed")
                    return
                if not plain:
                    return
                header = parse_header(plain)
                if header is None:
                    return
                _addrtype, dest_addr, dest_port, hlen = header
                dest_host = to_str(dest_addr)
                out = plain[hlen:]

            if not out:
                return

            family, sockaddr = await self._dns_resolver.resolve(dest_host,
                                                                dest_port)
            ip = sockaddr[0]
            if (not self._is_local and self._forbidden_iplist
                    and ip in self._forbidden_iplist):
                logging.debug("IP %s is in forbidden list, drop", ip)
                return
            ep = await self._get_client(client_addr, family)
            try:
                ep.transport.sendto(out, (ip, dest_port))
            except OSError as e:
                logging.debug("UDP sendto failed, evicting client: %s", e)
                self._clients.pop((client_addr, family), None)
                ep.close()
        except OSError as e:
            logging.debug("UDP server datagram error: %s", e)

    async def _on_client_datagram(self, client_addr, data: bytes,
                                  from_addr) -> None:
        if self._server_transport is None:
            return
        try:
            if self._is_local:
                try:
                    plain, _key, _iv = cryptor.decrypt_all(
                        self._password, self._method, data, self._crypto_path)
                except Exception:
                    logging.debug("UDP decrypt failed")
                    return
                if not plain:
                    return
                response = b"\x00\x00\x00" + plain
            else:
                payload = (pack_addr(from_addr[0])
                           + struct.pack(">H", from_addr[1]) + data)
                response = cryptor.encrypt_all(self._password, self._method,
                                               payload, self._crypto_path)
            if response:
                self._server_transport.sendto(response, client_addr)
        except OSError as e:
            logging.debug("UDP client datagram error: %s", e)
