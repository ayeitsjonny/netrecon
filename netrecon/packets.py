"""Hand-written parsers for Ethernet, IPv4, TCP and UDP headers.

Everything here uses only the standard library `struct` module, so you can
see exactly where each field lives in the raw bytes.

Struct format cheat sheet ("!" = network byte order, big-endian):
    B = 1 byte, H = 2 bytes, I = 4 bytes, 6s = 6 raw bytes
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

ETH_P_IP = 0x0800
PROTO_ICMP, PROTO_TCP, PROTO_UDP = 1, 6, 17
PROTO_NAMES = {PROTO_ICMP: "ICMP", PROTO_TCP: "TCP", PROTO_UDP: "UDP"}

# TCP flag bits, lowest bit first.
TCP_FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
             (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")]


@dataclass
class Ethernet:
    dst: str
    src: str
    ethertype: int
    payload: bytes = field(repr=False)


@dataclass
class IPv4:
    version: int
    header_len: int      # in bytes
    ttl: int
    protocol: int
    src: str
    dst: str
    total_len: int
    payload: bytes = field(repr=False)

    @property
    def protocol_name(self) -> str:
        return PROTO_NAMES.get(self.protocol, str(self.protocol))


@dataclass
class TCP:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    header_len: int
    flags: list[str]
    window: int
    payload: bytes = field(repr=False)


@dataclass
class UDP:
    src_port: int
    dst_port: int
    length: int
    payload: bytes = field(repr=False)


def mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def parse_ethernet(data: bytes) -> Ethernet:
    """Ethernet II: dst MAC (6) | src MAC (6) | EtherType (2) | payload"""
    if len(data) < 14:
        raise ValueError("frame too short for Ethernet header")
    dst, src, ethertype = struct.unpack("!6s6sH", data[:14])
    return Ethernet(mac(dst), mac(src), ethertype, data[14:])


def parse_ipv4(data: bytes) -> IPv4:
    """IPv4 header (20+ bytes). The first byte holds version (4 bits) + IHL (4 bits)."""
    if len(data) < 20:
        raise ValueError("packet too short for IPv4 header")
    ver_ihl, _tos, total_len, _id, _frag, ttl, proto, _csum, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", data[:20]
    )
    version = ver_ihl >> 4
    header_len = (ver_ihl & 0x0F) * 4   # IHL counts 32-bit words
    if version != 4 or header_len < 20:
        raise ValueError("not a valid IPv4 header")
    return IPv4(
        version, header_len, ttl, proto,
        socket.inet_ntoa(src), socket.inet_ntoa(dst),
        total_len, data[header_len:],
    )


def parse_tcp(data: bytes) -> TCP:
    """TCP header (20+ bytes). Data offset is the top 4 bits of byte 12."""
    if len(data) < 20:
        raise ValueError("segment too short for TCP header")
    src_port, dst_port, seq, ack, offset_byte, flag_byte, window = struct.unpack(
        "!HHIIBBH", data[:16]
    )
    header_len = (offset_byte >> 4) * 4
    flags = [name for bit, name in TCP_FLAGS if flag_byte & bit]
    return TCP(src_port, dst_port, seq, ack, header_len, flags, window, data[header_len:])


def parse_udp(data: bytes) -> UDP:
    """UDP header: src port | dst port | length | checksum (2 bytes each)."""
    if len(data) < 8:
        raise ValueError("datagram too short for UDP header")
    src_port, dst_port, length, _csum = struct.unpack("!HHHH", data[:8])
    return UDP(src_port, dst_port, length, data[8:])


def summarize_ip(data: bytes) -> str | None:
    """One-line summary of an IPv4 packet, or None if it isn't IPv4."""
    try:
        ip = parse_ipv4(data)
    except ValueError:
        return None
    base = f"{ip.protocol_name:<4} {ip.src}"
    try:
        if ip.protocol == PROTO_TCP:
            t = parse_tcp(ip.payload)
            return (f"{base}:{t.src_port} -> {ip.dst}:{t.dst_port} "
                    f"[{','.join(t.flags)}] seq={t.seq} ack={t.ack} len={len(t.payload)}")
        if ip.protocol == PROTO_UDP:
            u = parse_udp(ip.payload)
            return f"{base}:{u.src_port} -> {ip.dst}:{u.dst_port} len={len(u.payload)}"
    except ValueError:
        pass
    return f"{base} -> {ip.dst} ttl={ip.ttl}"


def summarize_ethernet(frame: bytes) -> str | None:
    eth = parse_ethernet(frame)
    if eth.ethertype != ETH_P_IP:
        return None
    return summarize_ip(eth.payload)
