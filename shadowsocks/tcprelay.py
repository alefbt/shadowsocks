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

"""TCP relay built on asyncio Streams.

A single :class:`TCPRelay` serves either as ``sslocal`` (a local SOCKS5 proxy
that encrypts and forwards to an ss-server) or ``ssserver`` (decrypts client
traffic and forwards to the real destination), selected by ``is_local``.
"""

from __future__ import annotations

import asyncio
import logging
import random
from typing import Callable, Optional

from shadowsocks import cryptor
from shadowsocks.common import parse_header, to_str
from shadowsocks.dns import AsyncDNSResolver

BUF_SIZE = 64 * 1024

# SOCKS5 constants
SOCKS_VERSION = 0x05
METHOD_NOAUTH = 0x00
CMD_CONNECT = 0x01
CMD_UDP_ASSOCIATE = 0x03

# Header can never be longer than 1 + 1 + 255 + 2 bytes.
MAX_HEADER_LEN = 512

Transform = Callable[[bytes], bytes]


class TCPRelay:
    def __init__(self, config: dict, dns_resolver: AsyncDNSResolver,
                 is_local: bool, stat_callback: Optional[Callable] = None):
        self._config = config
        self._dns_resolver = dns_resolver
        self._is_local = is_local
        self._stat_callback = stat_callback
        self._timeout = config["timeout"]
        self._password = config["password"]
        self._method = config["method"]
        self._crypto_path = config.get("crypto_path")
        self._forbidden_iplist = config.get("forbidden_ip")
        self._server: Optional[asyncio.AbstractServer] = None

        if is_local:
            self._listen_addr = config["local_address"]
            self._listen_port = config["local_port"]
        else:
            self._listen_addr = config["server"]
            self._listen_port = config["server_port"]

    async def start(self) -> asyncio.AbstractServer:
        self._server = await asyncio.start_server(
            self._handle, self._listen_addr, self._listen_port)
        return self._server

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        async with self._server:
            await self._server.serve_forever()

    def close(self) -> None:
        if self._server is not None:
            self._server.close()

    # -- connection handling --------------------------------------------

    def _new_cryptor(self) -> cryptor.Cryptor:
        return cryptor.Cryptor(self._password, self._method, self._crypto_path)

    def _get_a_server(self):
        server = self._config["server"]
        server_port = self._config["server_port"]
        if isinstance(server_port, list):
            server_port = random.choice(server_port)
        if isinstance(server, list):
            server = random.choice(server)
        return server, int(server_port)

    async def _handle(self, reader: asyncio.StreamReader,
                      writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            if self._is_local:
                await self._handle_local(reader, writer)
            else:
                await self._handle_server(reader, writer)
        except asyncio.TimeoutError:
            logging.debug("connection timed out: %s", peer)
        except (ConnectionError, OSError) as e:
            logging.debug("connection error from %s: %s", peer, e)
        except Exception as e:  # noqa: BLE001 - never let a handler kill server
            logging.error("error handling connection from %s: %s", peer, e)
            if self._config.get("verbose"):
                import traceback
                traceback.print_exc()
        finally:
            _close(writer)

    async def _read(self, reader: asyncio.StreamReader) -> bytes:
        return await asyncio.wait_for(reader.read(BUF_SIZE), self._timeout)

    async def _handle_local(self, reader, writer) -> None:
        # SOCKS5 method selection
        greeting = await self._read(reader)
        if len(greeting) < 3 or greeting[0] != SOCKS_VERSION:
            logging.warning("invalid SOCKS5 greeting")
            return
        nmethods = greeting[1]
        if METHOD_NOAUTH not in greeting[2:2 + nmethods]:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()

        # SOCKS5 request
        request = await self._read(reader)
        if len(request) < 4 or request[0] != SOCKS_VERSION:
            logging.warning("invalid SOCKS5 request")
            return
        cmd = request[1]
        if cmd == CMD_UDP_ASSOCIATE:
            await self._reply_udp_associate(reader, writer)
            return
        if cmd != CMD_CONNECT:
            logging.warning("unsupported SOCKS5 command %d", cmd)
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return

        ss_header = request[3:]
        header = parse_header(ss_header)
        if header is None:
            logging.warning("can not parse header")
            return
        _addrtype, dest_addr, dest_port, _hlen = header

        server_addr, server_port = self._get_a_server()
        logging.info("connecting %s:%d via %s:%d", to_str(dest_addr),
                     dest_port, server_addr, server_port)
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(server_addr, server_port),
                self._timeout)
        except (OSError, asyncio.TimeoutError) as e:
            logging.error("can not connect to ss-server %s:%d: %s",
                          server_addr, server_port, e)
            return

        # SOCKS5 success reply (BND addr/port are ignored by clients)
        writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x10\x10")
        await writer.drain()

        crypt = self._new_cryptor()
        try:
            remote_writer.write(crypt.encrypt(ss_header))
            await remote_writer.drain()
            await self._pipe(reader, writer, remote_reader, remote_writer,
                             up_transform=crypt.encrypt,
                             down_transform=crypt.decrypt)
        finally:
            _close(remote_writer)

    async def _reply_udp_associate(self, reader, writer) -> None:
        import socket as _socket
        import struct
        bnd_addr = self._config["local_address"]
        bnd_port = self._config["local_port"]
        try:
            packed = _socket.inet_pton(_socket.AF_INET, bnd_addr)
            atyp = b"\x01"
        except OSError:
            try:
                packed = _socket.inet_pton(_socket.AF_INET6, bnd_addr)
                atyp = b"\x04"
            except OSError:
                packed = _socket.inet_aton("127.0.0.1")
                atyp = b"\x01"
        writer.write(b"\x05\x00\x00" + atyp + packed +
                     struct.pack(">H", bnd_port))
        await writer.drain()
        # Hold the control connection open until the client disconnects.
        try:
            while await self._read(reader):
                pass
        except (asyncio.TimeoutError, OSError):
            pass

    async def _handle_server(self, reader, writer) -> None:
        crypt = self._new_cryptor()
        dest, initial = await self._read_ss_header(reader, crypt)
        if dest is None:
            logging.warning("can not parse header (wrong password/method?)")
            return
        dest_addr, dest_port = dest

        try:
            family, sockaddr = await self._dns_resolver.resolve(dest_addr,
                                                                dest_port)
        except OSError as e:
            logging.error("dns resolve failed for %s: %s",
                          to_str(dest_addr), e)
            return
        ip = sockaddr[0]
        if self._forbidden_iplist and ip in self._forbidden_iplist:
            logging.info("IP %s is in forbidden list, reject", ip)
            return

        logging.info("connecting %s:%d", to_str(dest_addr), dest_port)
        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(ip, dest_port), self._timeout)
        except (OSError, asyncio.TimeoutError) as e:
            logging.error("can not connect to %s:%d: %s", to_str(dest_addr),
                          dest_port, e)
            return

        try:
            if initial:
                remote_writer.write(initial)
                await remote_writer.drain()
            await self._pipe(reader, writer, remote_reader, remote_writer,
                             up_transform=crypt.decrypt,
                             down_transform=crypt.encrypt)
        finally:
            _close(remote_writer)

    async def _read_ss_header(self, reader, crypt):
        """Read+decrypt until a full ss request header is available.

        Returns ``((dest_addr, dest_port), remaining_plaintext)`` or
        ``(None, b'')`` if the stream ends or the header is invalid.
        """
        buf = b""
        while True:
            data = await self._read(reader)
            if not data:
                return None, b""
            buf += crypt.decrypt(data)
            header = parse_header(buf)
            if header is not None:
                _addrtype, dest_addr, dest_port, hlen = header
                return (dest_addr, dest_port), buf[hlen:]
            if len(buf) > MAX_HEADER_LEN:
                return None, b""

    async def _pipe(self, local_reader, local_writer, remote_reader,
                    remote_writer, up_transform: Transform,
                    down_transform: Transform) -> None:
        """Copy bytes in both directions until either side closes."""
        up = asyncio.create_task(
            self._copy(local_reader, remote_writer, up_transform))
        down = asyncio.create_task(
            self._copy(remote_reader, local_writer, down_transform))
        done, pending = await asyncio.wait(
            {up, down}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        # let the cancelled direction unwind (close/clean) before we return
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        # surface unexpected exceptions from the finished direction
        for task in done:
            with_exc = task.exception()
            if with_exc and not isinstance(
                    with_exc, (asyncio.CancelledError, asyncio.TimeoutError,
                               ConnectionError, OSError)):
                raise with_exc

    async def _copy(self, reader, writer, transform: Transform) -> None:
        # A single idle timeout (reset after each read) rather than a fresh
        # wait_for timer per chunk: cheaper on the hot path, and a connection
        # that goes quiet for longer than the timeout is torn down.
        loop = asyncio.get_running_loop()
        async with asyncio.timeout(self._timeout) as cm:
            while True:
                data = await reader.read(BUF_SIZE)
                if not data:
                    break
                if self._stat_callback:
                    self._stat_callback(self._listen_port, len(data))
                out = transform(data)
                if out:
                    writer.write(out)
                    await writer.drain()
                cm.reschedule(loop.time() + self._timeout)


def _close(writer: Optional[asyncio.StreamWriter]) -> None:
    if writer is not None and not writer.is_closing():
        try:
            writer.close()
        except Exception:
            pass
