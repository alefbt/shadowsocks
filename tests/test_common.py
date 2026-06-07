import socket

import pytest

from shadowsocks import common


# --- parse_header (golden vectors from the original test suite) ----------

def test_parse_header_host():
    assert common.parse_header(b"\x03\x0ewww.google.com\x00\x50") == (
        3, b"www.google.com", 80, 18)


def test_parse_header_ipv4():
    assert common.parse_header(b"\x01\x08\x08\x08\x08\x00\x35") == (
        1, b"8.8.8.8", 53, 7)


def test_parse_header_ipv6():
    data = (b"\x04$\x04h\x00@\x05\x08\x05\x00\x00\x00\x00\x00"
            b"\x00\x10\x11\x00\x50")
    assert common.parse_header(data) == (
        4, b"2404:6800:4005:805::1011", 80, 19)


@pytest.mark.parametrize("data", [
    b"",                       # empty
    b"\x01\x08\x08",           # ipv4 truncated
    b"\x03\x0ewww.goo",        # host truncated
    b"\x04\x00\x00",           # ipv6 truncated
    b"\x02abc",                # unsupported addrtype
    b"\x03\x00\x00\x50",       # host addrtype with zero-length name
])
def test_parse_header_malformed_returns_none(data):
    assert common.parse_header(data) is None


# --- pack_addr / add_header ----------------------------------------------

def test_pack_addr():
    assert common.pack_addr(b"8.8.8.8") == b"\x01\x08\x08\x08\x08"
    assert common.pack_addr(b"2404:6800:4005:805::1011") == (
        b"\x04$\x04h\x00@\x05\x08\x05\x00\x00\x00\x00\x00\x00\x10\x11")
    assert common.pack_addr(b"www.google.com") == b"\x03\x0ewww.google.com"


def test_add_header_roundtrips_through_parse_header():
    for addr in (b"8.8.8.8", b"2404:6800:4005:805::1011", b"www.google.com"):
        header = common.add_header(addr, 443, b"payload")
        result = common.parse_header(header)
        assert result is not None
        _atyp, dest_addr, dest_port, hlen = result
        assert dest_addr == addr
        assert dest_port == 443
        assert header[hlen:] == b"payload"


def test_pack_addr_accepts_str():
    assert common.pack_addr("8.8.8.8") == b"\x01\x08\x08\x08\x08"


# --- inet_pton / inet_ntop -----------------------------------------------

def test_inet_conv_ipv4():
    packed = common.inet_pton(socket.AF_INET, b"8.8.4.4")
    assert common.inet_ntop(socket.AF_INET, packed) == b"8.8.4.4"


def test_inet_conv_ipv6():
    packed = common.inet_pton(socket.AF_INET6, b"2404:6800:4005:805::1011")
    assert common.inet_ntop(socket.AF_INET6, packed) == \
        b"2404:6800:4005:805::1011"


# --- is_ip ----------------------------------------------------------------

def test_is_ip():
    assert common.is_ip("127.0.0.1") == socket.AF_INET
    assert common.is_ip(b"::1") == socket.AF_INET6
    assert common.is_ip("www.google.com") is False
    assert common.is_ip("not an ip") is False


# --- to_bytes / to_str ----------------------------------------------------

def test_to_bytes_to_str():
    assert common.to_bytes("abc") == b"abc"
    assert common.to_bytes(b"abc") == b"abc"
    assert common.to_str(b"abc") == "abc"
    assert common.to_str("abc") == "abc"


# --- IPNetwork (golden vectors from the original test suite) -------------

def test_ip_network():
    net = common.IPNetwork(
        "127.0.0.0/24,::ff:1/112,::1,192.168.1.1,192.0.2.0")
    assert "127.0.0.1" in net
    assert "127.0.1.1" not in net
    assert "::ff:ffff" in net
    assert "::ffff:1" not in net
    assert "::1" in net
    assert "::2" not in net
    assert "192.168.1.1" in net
    assert "192.168.1.2" not in net
    assert "192.0.2.1" in net
    assert "192.0.3.1" in net  # 192.0.2.0 implicitly treated as /23
    assert "www.google.com" not in net


def test_ip_network_empty_entries_ignored():
    net = common.IPNetwork("127.0.0.0/8,")
    assert "127.0.0.1" in net
    assert "8.8.8.8" not in net
