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
from shadowsocks.shell import expand_port_password
from shadowsocks.tcprelay import TCPRelay
from shadowsocks.udprelay import UDPRelay


async def _run(config: dict) -> None:
    port_password = expand_port_password(config)
    if config.get("password") and config.get("port_password"):
        logging.warning("warning: port_password should not be used with "
                        "server_port and password. server_port and password "
                        "will be ignored")

    resolver = AsyncDNSResolver(prefer_ipv6=config.get("prefer_ipv6", False))
    relays = []
    for port, password in port_password.items():
        a_config = dict(config)
        a_config["server_port"] = int(port)
        a_config["password"] = password
        logging.info("starting server at %s:%s", a_config["server"], port)
        tcp = TCPRelay(a_config, resolver, is_local=False)
        udp = UDPRelay(a_config, resolver, is_local=False)
        await tcp.start()
        await udp.start()
        relays.append(tcp)
        relays.append(udp)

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
        for relay in relays:
            relay.close()


def main() -> None:
    shell.check_python()
    config = shell.get_config(False)
    try:
        asyncio.run(_run(config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
