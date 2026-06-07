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

from __future__ import annotations

import getopt
import json
import logging
import os
import sys

from shadowsocks import cryptor
from shadowsocks.common import IPNetwork, to_bytes, to_str

VERBOSE_LEVEL = 5

verbose = 0

# Default cipher: an AEAD method, so traffic is authenticated (resistant to
# active tampering) out of the box.
DEFAULT_METHOD = "aes-256-gcm"

# Legacy ciphers with no authentication / broken primitives. They remain usable
# (config compatibility) but warrant a loud warning. The *-cfb/-ofb/-ctr stream
# modes are caught by suffix in is_insecure_method rather than enumerated here.
INSECURE_METHODS = frozenset({"table", "rc4", "rc4-md5"})


def is_insecure_method(method: str) -> bool:
    """True for legacy/unauthenticated ciphers (broken or no integrity)."""
    method = (method or "").lower()
    return (method in INSECURE_METHODS
            or method.endswith(("-cfb", "-ofb", "-ctr", "-cfb128")))

MIN_PYTHON = (3, 11)


def check_python() -> None:
    if sys.version_info < MIN_PYTHON:
        print("Python %d.%d+ required" % MIN_PYTHON)
        sys.exit(1)


def print_exception(e: BaseException) -> None:
    global verbose
    logging.error(e)
    if verbose > 0:
        import traceback
        traceback.print_exc()


def print_shadowsocks() -> None:
    from shadowsocks import __version__
    print("Shadowsocks %s" % __version__)


def find_config() -> str | None:
    config_path = "config.json"
    if os.path.exists(config_path):
        return config_path
    config_path = os.path.join(os.path.dirname(__file__), "../", "config.json")
    if os.path.exists(config_path):
        return config_path
    return None


def parse_json_in_str(data: str) -> dict:
    """Parse a JSON config string into a dict (native ``str`` values)."""
    return json.loads(data)


def expand_port_password(config: dict) -> dict:
    """Return a ``{port: password}`` mapping from the server config.

    Honors an explicit ``port_password`` map; otherwise builds one from
    ``server_port`` (which may be a single port or a list) + ``password``.
    """
    port_password = config.get("port_password")
    if port_password:
        return {str(k): v for k, v in port_password.items()}
    server_port = config["server_port"]
    password = config["password"]
    if isinstance(server_port, list):
        return {str(p): password for p in server_port}
    return {str(server_port): password}


def check_config(config: dict, is_local: bool) -> None:
    if is_local:
        if config.get("server", None) is None:
            logging.error("server addr not specified")
            print_help(is_local)
            sys.exit(2)
        config["server"] = to_str(config["server"])
    else:
        config["server"] = to_str(config.get("server", "0.0.0.0"))
        try:
            config["forbidden_ip"] = \
                IPNetwork(config.get("forbidden_ip", "127.0.0.0/8,::1/128"))
        except Exception as e:
            logging.error(e)
            sys.exit(2)

    if is_local and not config.get("password", None):
        logging.error("password not specified")
        print_help(is_local)
        sys.exit(2)

    if not is_local and not config.get("password", None) \
            and not config.get("port_password", None):
        logging.error("password or port_password not specified")
        print_help(is_local)
        sys.exit(2)

    if "local_port" in config:
        config["local_port"] = int(config["local_port"])

    if "server_port" in config and not isinstance(config["server_port"], list):
        config["server_port"] = int(config["server_port"])

    if config.get("local_address", "") in ("0.0.0.0",):
        logging.warning("warning: local set to listen on 0.0.0.0, "
                        "it's not safe")
    if config.get("server", "") in ("127.0.0.1", "localhost"):
        logging.warning("warning: server set to listen on %s:%s, are you "
                        "sure?", to_str(config["server"]),
                        config["server_port"])
    method = (config.get("method", "") or "").lower()
    if is_insecure_method(method):
        logging.warning("warning: %s is a legacy/unauthenticated cipher and is "
                        "not safe against active attacks; prefer an AEAD method "
                        "like %s", method, DEFAULT_METHOD)
    if config.get("timeout", 300) < 100:
        logging.warning("warning: your timeout %d seems too short",
                        int(config.get("timeout")))
    if config.get("timeout", 300) > 600:
        logging.warning("warning: your timeout %d seems too long",
                        int(config.get("timeout")))
    if config.get("password") in (b"mypassword", "mypassword"):
        logging.error("DON'T USE DEFAULT PASSWORD! Please change it in your "
                      "config.json!")
        sys.exit(1)
    if config.get("user", None) is not None and os.name != "posix":
        logging.error("user can be used only on Unix")
        sys.exit(1)
    if config.get("dns_server", None) is not None:
        if not isinstance(config["dns_server"], list):
            config["dns_server"] = to_str(config["dns_server"])
        else:
            config["dns_server"] = [to_str(ds) for ds in config["dns_server"]]
        logging.info("Specified DNS server: %s", config["dns_server"])

    config["crypto_path"] = {"openssl": config["libopenssl"],
                             "mbedtls": config["libmbedtls"],
                             "sodium": config["libsodium"]}

    cryptor.try_cipher(config["password"], config["method"],
                       config["crypto_path"])


def get_config(is_local: bool) -> dict:
    global verbose

    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)-s: %(message)s")
    if is_local:
        shortopts = "hd:s:b:p:k:l:m:c:t:vq"
        longopts = ["help", "user=", "libopenssl=", "libmbedtls=",
                    "libsodium=", "version"]
    else:
        shortopts = "hd:s:p:k:m:c:t:vq"
        longopts = ["help", "forbidden-ip=", "user=", "version",
                    "libopenssl=", "libmbedtls=", "libsodium=", "prefer-ipv6"]
    try:
        config_path = find_config()
        optlist, args = getopt.getopt(sys.argv[1:], shortopts, longopts)
        for key, value in optlist:
            if key == "-c":
                config_path = value

        if config_path:
            logging.info("loading config from %s", config_path)
            with open(config_path, "rb") as f:
                try:
                    config = parse_json_in_str(f.read().decode("utf8"))
                except ValueError as e:
                    logging.error("found an error in config.json: %s", str(e))
                    sys.exit(1)
        else:
            config = {}

        v_count = 0
        for key, value in optlist:
            if key == "-p":
                config["server_port"] = int(value)
            elif key == "-k":
                config["password"] = to_bytes(value)
            elif key == "-l":
                config["local_port"] = int(value)
            elif key == "-s":
                config["server"] = to_str(value)
            elif key == "-m":
                config["method"] = to_str(value)
            elif key == "-b":
                config["local_address"] = to_str(value)
            elif key == "-v":
                v_count += 1
                config["verbose"] = v_count
            elif key == "-t":
                config["timeout"] = int(value)
            elif key == "--libopenssl":
                config["libopenssl"] = to_str(value)
            elif key == "--libmbedtls":
                config["libmbedtls"] = to_str(value)
            elif key == "--libsodium":
                config["libsodium"] = to_str(value)
            elif key == "--user":
                config["user"] = to_str(value)
            elif key == "--forbidden-ip":
                config["forbidden_ip"] = to_str(value).split(",")
            elif key in ("-h", "--help"):
                print_help(is_local)
                sys.exit(0)
            elif key == "--version":
                print_shadowsocks()
                sys.exit(0)
            elif key == "-q":
                v_count -= 1
                config["verbose"] = v_count
            elif key == "--prefer-ipv6":
                config["prefer_ipv6"] = True
    except getopt.GetoptError as e:
        print(e, file=sys.stderr)
        print_help(is_local)
        sys.exit(2)

    if not config:
        logging.error("config not specified")
        print_help(is_local)
        sys.exit(2)

    config["password"] = to_bytes(config.get("password", b""))
    config["method"] = to_str(config.get("method", DEFAULT_METHOD))
    config["port_password"] = config.get("port_password", None)
    config["timeout"] = int(config.get("timeout", 300))
    config["verbose"] = config.get("verbose", False)
    config["local_address"] = to_str(config.get("local_address", "127.0.0.1"))
    config["local_port"] = config.get("local_port", 1080)
    config["prefer_ipv6"] = config.get("prefer_ipv6", False)
    config["server_port"] = config.get("server_port", 8388)
    config["dns_server"] = config.get("dns_server", None)
    config["libopenssl"] = config.get("libopenssl", None)
    config["libmbedtls"] = config.get("libmbedtls", None)
    config["libsodium"] = config.get("libsodium", None)

    logging.getLogger("").handlers = []
    logging.addLevelName(VERBOSE_LEVEL, "VERBOSE")
    if config["verbose"] >= 2:
        level = VERBOSE_LEVEL
    elif config["verbose"] == 1:
        level = logging.DEBUG
    elif config["verbose"] == -1:
        level = logging.WARN
    elif config["verbose"] <= -2:
        level = logging.ERROR
    else:
        level = logging.INFO
    verbose = config["verbose"]
    logging.basicConfig(level=level,
                        format="%(asctime)s %(levelname)-8s %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")

    check_config(config, is_local)
    return config


def print_help(is_local: bool) -> None:
    if is_local:
        print_local_help()
    else:
        print_server_help()


_METHODS_HELP = """                         Sodium:
                            chacha20-poly1305, chacha20-ietf-poly1305,
                            xchacha20-ietf-poly1305,
                            sodium:aes-256-gcm,
                            salsa20, chacha20, chacha20-ietf.
                         OpenSSL:
                            aes-{128|192|256}-gcm, aes-{128|192|256}-cfb,
                            aes-{128|192|256}-ofb, aes-{128|192|256}-ctr,
                            camellia-{128|192|256}-cfb,
                            bf-cfb, cast5-cfb, des-cfb, idea-cfb,
                            rc2-cfb, seed-cfb,
                            rc4, rc4-md5, table.
                         mbedTLS:
                            mbedtls:aes-{128|192|256}-cfb128,
                            mbedtls:aes-{128|192|256}-ctr,
                            mbedtls:camellia-{128|192|256}-cfb128,
                            mbedtls:aes-{128|192|256}-gcm"""


def print_local_help() -> None:
    print("""usage: sslocal [OPTION]...
A fast tunnel proxy that helps you bypass firewalls.

You can supply configurations via either config file or command line arguments.

Proxy options:
  -c CONFIG              path to config file
  -s SERVER_ADDR         server address
  -p SERVER_PORT         server port, default: 8388
  -b LOCAL_ADDR          local binding address, default: 127.0.0.1
  -l LOCAL_PORT          local port, default: 1080
  -k PASSWORD            password
  -m METHOD              encryption method, default: aes-256-gcm
%s
  -t TIMEOUT             timeout in seconds, default: 300
  --libopenssl=PATH      custom openssl crypto lib path
  --libmbedtls=PATH      custom mbedtls crypto lib path
  --libsodium=PATH       custom sodium crypto lib path

General options:
  -h, --help             show this help message and exit
  --user=USER            username to run as
  -v, -vv                verbose mode
  -q, -qq                quiet mode, only show warnings/errors
  --version              show version information

Online help: <https://github.com/shadowsocks/shadowsocks>
""" % _METHODS_HELP)


def print_server_help() -> None:
    print("""usage: ssserver [OPTION]...
A fast tunnel proxy that helps you bypass firewalls.

You can supply configurations via either config file or command line arguments.

Proxy options:
  -c CONFIG              path to config file
  -s SERVER_ADDR         server address, default: 0.0.0.0
  -p SERVER_PORT         server port, default: 8388
  -k PASSWORD            password
  -m METHOD              encryption method, default: aes-256-gcm
%s
  -t TIMEOUT             timeout in seconds, default: 300
  --forbidden-ip=IPLIST  comma seperated IP list forbidden to connect
  --prefer-ipv6          resolve ipv6 address first
  --libopenssl=PATH      custom openssl crypto lib path
  --libmbedtls=PATH      custom mbedtls crypto lib path
  --libsodium=PATH       custom sodium crypto lib path

General options:
  -h, --help             show this help message and exit
  --user USER            username to run as
  -v, -vv                verbose mode
  -q, -qq                quiet mode, only show warnings/errors
  --version              show version information

Online help: <https://github.com/shadowsocks/shadowsocks>
""" % _METHODS_HELP)
