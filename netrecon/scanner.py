"""TCP connect scanner with threading and banner grabbing.

A "connect scan" completes the full TCP three-way handshake:

    you  --SYN-->      target
    you  <--SYN/ACK--  target   (port open)
    you  --ACK-->      target   (connection established, then we close it)

If the target replies RST instead, the port is closed. If nothing comes
back before the timeout, a firewall is probably dropping packets (filtered).
"""

from __future__ import annotations

import errno
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .ports import service_name

OPEN, CLOSED, FILTERED = "open", "closed", "filtered"

# Some services (HTTP) wait for the client to speak first, so we nudge them.
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
HTTP_PORTS = {80, 8000, 8008, 8080, 8443, 443}


@dataclass
class PortResult:
    port: int
    state: str
    service: str = "unknown"
    banner: str = ""


def resolve(host: str) -> str:
    """Return the IPv4 address for a hostname (or the IP itself)."""
    return socket.gethostbyname(host)


def scan_port(ip: str, port: int, timeout: float = 1.0, grab_banner: bool = False) -> PortResult:
    """Try a full TCP connection to one port and classify the result."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((ip, port))  # returns an errno instead of raising
        if code == 0:
            banner = _grab_banner(sock, port, timeout) if grab_banner else ""
            return PortResult(port, OPEN, service_name(port), banner)
        if code in (errno.ECONNREFUSED,):
            return PortResult(port, CLOSED, service_name(port))
        return PortResult(port, FILTERED, service_name(port))
    except socket.timeout:
        return PortResult(port, FILTERED, service_name(port))
    except OSError:
        return PortResult(port, FILTERED, service_name(port))
    finally:
        sock.close()


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """Read the first bytes a service sends (e.g. 'SSH-2.0-OpenSSH_9.6')."""
    sock.settimeout(min(timeout, 2.0))
    try:
        if port in HTTP_PORTS:
            sock.sendall(HTTP_PROBE)
        data = sock.recv(1024)
    except (socket.timeout, OSError):
        return ""
    text = data.decode("utf-8", errors="replace").strip()
    return text.splitlines()[0][:100] if text else ""


def scan(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    workers: int = 100,
    grab_banner: bool = False,
) -> list[PortResult]:
    """Scan many ports at once using a thread pool. Results are sorted by port."""
    ip = resolve(host)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda p: scan_port(ip, p, timeout, grab_banner), ports))
    return sorted(results, key=lambda r: r.port)
