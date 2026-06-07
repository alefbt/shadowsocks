#!/usr/bin/env python3
# -*- coding: utf-8 -*-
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

import asyncio
import logging

from shadowsocks import shell
from shadowsocks.dns import AsyncDNSResolver
from shadowsocks.tcprelay import TCPRelay
from shadowsocks.udprelay import UDPRelay


async def _run(config: dict) -> None:
    logging.info("starting local at %s:%d", config["local_address"],
                 config["local_port"])

    resolver = AsyncDNSResolver(prefer_ipv6=config.get("prefer_ipv6", False))
    tcp = TCPRelay(config, resolver, is_local=True)
    udp = UDPRelay(config, resolver, is_local=True)

    await tcp.start()
    await udp.start()

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    import signal
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # pragma: no cover - Windows
            pass

    try:
        await stop.wait()
    finally:
        tcp.close()
        udp.close()


def main() -> None:
    shell.check_python()
    config = shell.get_config(True)
    try:
        asyncio.run(_run(config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
