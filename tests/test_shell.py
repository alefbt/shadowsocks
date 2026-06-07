import pytest

from shadowsocks import shell


def test_parse_json_in_str():
    cfg = shell.parse_json_in_str(
        '{"server": "1.2.3.4", "server_port": 8388, "password": "pw"}')
    assert cfg == {"server": "1.2.3.4", "server_port": 8388, "password": "pw"}
    # values stay native str (not bytes)
    assert isinstance(cfg["server"], str)


def test_parse_json_invalid_raises_valueerror():
    with pytest.raises(ValueError) as exc_info:
        shell.parse_json_in_str("{not valid json}")
    # the fix for the old `e.message` bug: str(e) must work on Python 3
    assert str(exc_info.value)


def test_expand_port_password_single_port():
    config = {"server_port": 8388, "password": b"pw", "port_password": None}
    assert shell.expand_port_password(config) == {"8388": b"pw"}


def test_expand_port_password_list_of_ports():
    config = {"server_port": [8388, 8389], "password": b"pw",
              "port_password": None}
    assert shell.expand_port_password(config) == {
        "8388": b"pw", "8389": b"pw"}


def test_expand_port_password_explicit_map_wins():
    config = {"server_port": 8388, "password": b"ignored",
              "port_password": {8001: b"a", "8002": b"b"}}
    assert shell.expand_port_password(config) == {"8001": b"a", "8002": b"b"}


def test_check_python_passes_on_current_interpreter():
    # running under a supported interpreter must not exit
    shell.check_python()


def test_default_method_is_aead():
    # default cipher must be authenticated (AEAD), not a bare stream cipher
    assert shell.DEFAULT_METHOD == "aes-256-gcm"


@pytest.mark.parametrize("method", [
    "table", "rc4", "rc4-md5",
    "aes-256-cfb", "aes-128-ofb", "aes-256-ctr", "bf-cfb",
    "mbedtls:aes-256-cfb128", "AES-256-CFB",
])
def test_is_insecure_method_flags_legacy(method):
    assert shell.is_insecure_method(method) is True


@pytest.mark.parametrize("method", [
    "aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
])
def test_is_insecure_method_passes_aead(method):
    assert shell.is_insecure_method(method) is False
