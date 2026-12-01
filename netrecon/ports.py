"""Parse port specifications like "22,80,443" or "1-1024" or "20-25,80"."""

from __future__ import annotations

# Small map of well-known ports used to label results.
COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 27017: "mongodb",
}

TOP_PORTS = sorted(COMMON_SERVICES)


def parse_ports(spec: str) -> list[int]:
    """Turn a port spec string into a sorted list of unique ports.

    >>> parse_ports("80,22,20-23")
    [20, 21, 22, 23, 80]
    >>> parse_ports("top")[:3]
    [21, 22, 23]
    """
    spec = spec.strip().lower()
    if spec == "top":
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))

    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"bad range {part!r}: start is greater than end")
            _check(start)
            _check(end)
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            _check(port)
            ports.add(port)
    if not ports:
        raise ValueError("no ports given")
    return sorted(ports)


def service_name(port: int) -> str:
    return COMMON_SERVICES.get(port, "unknown")


def _check(port: int) -> None:
    if not 1 <= port <= 65535:
        raise ValueError(f"port {port} out of range 1-65535")
