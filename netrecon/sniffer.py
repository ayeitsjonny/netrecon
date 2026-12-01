"""Packet sniffer that decodes headers with our own parsers (packets.py).

Capture backends:
  * Linux: a raw AF_PACKET socket from the standard library (no install needed).
  * Anywhere else (Windows/macOS): Scapy captures the bytes, we still parse them.

Both need root/Administrator. On Windows, install Npcap first.
"""

from __future__ import annotations

import socket
import sys
from typing import Callable, Iterator

from . import packets

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4  # on loopback every packet is seen twice: once out, once in


def _matches(ip: packets.IPv4, proto: str | None, port: int | None) -> bool:
    if proto and ip.protocol_name.lower() != proto.lower():
        return False
    if port is None:
        return True
    try:
        if ip.protocol == packets.PROTO_TCP:
            t = packets.parse_tcp(ip.payload)
            return port in (t.src_port, t.dst_port)
        if ip.protocol == packets.PROTO_UDP:
            u = packets.parse_udp(ip.payload)
            return port in (u.src_port, u.dst_port)
    except ValueError:
        return False
    return False


def _frames_linux(iface: str | None) -> Iterator[bytes]:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    if iface:
        sock.bind((iface, 0))
    try:
        while True:
            frame, addr = sock.recvfrom(65535)
            if addr[0] == "lo" and addr[2] == PACKET_OUTGOING:
                continue
            yield frame
    finally:
        sock.close()


def _frames_scapy(iface: str | None) -> Iterator[bytes]:
    try:
        from scapy.all import sniff  # type: ignore
    except ImportError:
        sys.exit("Scapy is required on this OS: pip install scapy")
    import queue
    import threading

    q: "queue.Queue[bytes]" = queue.Queue()
    t = threading.Thread(
        target=lambda: sniff(iface=iface, prn=lambda p: q.put(bytes(p)), store=False),
        daemon=True,
    )
    t.start()
    while True:
        yield q.get()


def frames(iface: str | None = None) -> Iterator[bytes]:
    """Yield raw Ethernet frames from the best available backend."""
    if sys.platform.startswith("linux"):
        return _frames_linux(iface)
    return _frames_scapy(iface)


def sniff(
    iface: str | None = None,
    count: int = 0,
    proto: str | None = None,
    port: int | None = None,
    out: Callable[[str], None] = print,
) -> int:
    """Print a summary line per matching IPv4 packet. count=0 means forever."""
    seen = 0
    for frame in frames(iface):
        try:
            eth = packets.parse_ethernet(frame)
            if eth.ethertype != packets.ETH_P_IP:
                continue
            ip = packets.parse_ipv4(eth.payload)
        except ValueError:
            continue
        if not _matches(ip, proto, port):
            continue
        line = packets.summarize_ip(eth.payload)
        if line:
            seen += 1
            out(f"{seen:>5}  {line}")
        if count and seen >= count:
            break
    return seen
