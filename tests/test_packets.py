"""Build packets byte-by-byte with struct, then check our parsers decode them."""

import socket
import struct

import pytest

from netrecon import packets


def make_tcp(sport=12345, dport=80, seq=1000, ack=0, flags=0x02, payload=b""):
    offset_byte = 5 << 4  # 5 words = 20 bytes, no options
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, offset_byte, flags, 64240, 0, 0)
    return hdr + payload


def make_udp(sport=5353, dport=53, payload=b"hi"):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def make_ipv4(proto, payload, src="10.0.0.1", dst="10.0.0.2", ttl=64):
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | 5, 0, total, 1, 0, ttl, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr + payload


def make_eth(payload, ethertype=0x0800):
    dst = bytes.fromhex("ffffffffffff")
    src = bytes.fromhex("001122334455")
    return struct.pack("!6s6sH", dst, src, ethertype) + payload


def test_ethernet():
    eth = packets.parse_ethernet(make_eth(b"data"))
    assert eth.src == "00:11:22:33:44:55"
    assert eth.dst == "ff:ff:ff:ff:ff:ff"
    assert eth.ethertype == 0x0800
    assert eth.payload == b"data"


def test_ipv4_tcp_syn():
    ip = packets.parse_ipv4(make_ipv4(6, make_tcp(flags=0x02)))
    assert (ip.src, ip.dst, ip.ttl, ip.protocol_name) == ("10.0.0.1", "10.0.0.2", 64, "TCP")
    tcp = packets.parse_tcp(ip.payload)
    assert (tcp.src_port, tcp.dst_port, tcp.seq) == (12345, 80, 1000)
    assert tcp.flags == ["SYN"]


def test_tcp_synack_flags_and_payload():
    tcp = packets.parse_tcp(make_tcp(flags=0x12, payload=b"hello"))
    assert tcp.flags == ["SYN", "ACK"]
    assert tcp.payload == b"hello"


def test_udp():
    udp = packets.parse_udp(make_udp(payload=b"abc"))
    assert (udp.src_port, udp.dst_port, udp.length, udp.payload) == (5353, 53, 11, b"abc")


def test_summaries():
    frame = make_eth(make_ipv4(6, make_tcp(flags=0x12)))
    line = packets.summarize_ethernet(frame)
    assert "10.0.0.1:12345 -> 10.0.0.2:80" in line and "[SYN,ACK]" in line
    assert "UDP" in packets.summarize_ip(make_ipv4(17, make_udp()))
    assert packets.summarize_ethernet(make_eth(b"x" * 30, ethertype=0x86DD)) is None


@pytest.mark.parametrize("fn", [packets.parse_ethernet, packets.parse_ipv4,
                                packets.parse_tcp, packets.parse_udp])
def test_too_short(fn):
    with pytest.raises(ValueError):
        fn(b"\x00")
