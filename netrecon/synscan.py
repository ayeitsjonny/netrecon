"""SYN ("half-open") scan using Scapy.

Instead of finishing the handshake, we send only the SYN and read the reply:

    SYN/ACK  -> open      (we answer RST so the connection never completes)
    RST      -> closed
    nothing / ICMP unreachable -> filtered

Because no full connection is made, many services never log it - that's why
it's called "stealthier" than a connect scan. Needs root/Administrator.
"""

from __future__ import annotations

import random

from .ports import service_name
from .scanner import CLOSED, FILTERED, OPEN, PortResult, resolve

SYN_ACK = 0x12
RST = 0x04


def syn_scan(host: str, ports: list[int], timeout: float = 2.0) -> list[PortResult]:
    try:
        from scapy.all import IP, TCP, conf, sr  # type: ignore
    except ImportError as exc:
        raise SystemExit("SYN scan needs Scapy: pip install scapy") from exc

    conf.verb = 0
    ip = resolve(host)
    sport = random.randint(1025, 65000)
    probes = IP(dst=ip) / TCP(sport=sport, dport=ports, flags="S")
    answered, _unanswered = sr(probes, timeout=timeout, retry=1)

    states = {p: FILTERED for p in ports}
    resets = []
    for sent, reply in answered:
        port = sent[TCP].dport
        if reply.haslayer(TCP):
            flags = int(reply[TCP].flags)
            if flags & SYN_ACK == SYN_ACK:
                states[port] = OPEN
                resets.append(IP(dst=ip) / TCP(sport=sport, dport=port, flags="R",
                                               seq=reply[TCP].ack))
            elif flags & RST:
                states[port] = CLOSED
        # ICMP replies (type 3) mean filtered, which is already the default.

    if resets:
        from scapy.all import send  # type: ignore
        send(resets)

    return [PortResult(p, states[p], service_name(p)) for p in sorted(ports)]
