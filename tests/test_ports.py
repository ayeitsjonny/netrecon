import pytest

from netrecon.ports import parse_ports, service_name


def test_single_and_list():
    assert parse_ports("80") == [80]
    assert parse_ports("443,22,80") == [22, 80, 443]


def test_ranges_and_dedup():
    assert parse_ports("20-23,22") == [20, 21, 22, 23]


def test_keywords():
    assert 22 in parse_ports("top")
    assert len(parse_ports("all")) == 65535


@pytest.mark.parametrize("bad", ["0", "70000", "100-50", "", "abc"])
def test_invalid(bad):
    with pytest.raises(ValueError):
        parse_ports(bad)


def test_service_name():
    assert service_name(22) == "ssh"
    assert service_name(4444) == "unknown"
