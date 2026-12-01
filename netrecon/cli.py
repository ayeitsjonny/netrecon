"""Command-line interface: python -m netrecon {scan,syn,sniff} ..."""

from __future__ import annotations

import argparse
import json
import sys
import time

from . import __version__
from .ports import parse_ports
from .scanner import OPEN, PortResult, scan

ETHICS = ("Only scan hosts you own or have written permission to test "
          "(e.g. your own VMs or scanme.nmap.org).")


def _print_results(results: list[PortResult], show_closed: bool) -> None:
    shown = [r for r in results if show_closed or r.state == OPEN]
    if not shown:
        print("No open ports found.")
        return
    print(f"{'PORT':<10}{'STATE':<10}{'SERVICE':<14}BANNER")
    for r in shown:
        print(f"{str(r.port) + '/tcp':<10}{r.state:<10}{r.service:<14}{r.banner}")


def _write_json(path: str, host: str, results: list[PortResult]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"host": host, "results": [r.__dict__ for r in results]}, f, indent=2)
    print(f"Saved results to {path}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="netrecon", description=f"Port scanner & sniffer. {ETHICS}")
    p.add_argument("--version", action="version", version=f"netrecon {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="TCP connect scan (no root needed)")
    s.add_argument("host")
    s.add_argument("-p", "--ports", default="top", help='e.g. "22,80", "1-1024", "top", "all"')
    s.add_argument("-t", "--timeout", type=float, default=1.0)
    s.add_argument("-w", "--workers", type=int, default=100)
    s.add_argument("-b", "--banner", action="store_true", help="grab service banners")
    s.add_argument("--all", action="store_true", help="also show closed/filtered ports")
    s.add_argument("-o", "--output", help="save results as JSON")

    y = sub.add_parser("syn", help="SYN half-open scan (needs root + Scapy)")
    y.add_argument("host")
    y.add_argument("-p", "--ports", default="top")
    y.add_argument("-t", "--timeout", type=float, default=2.0)
    y.add_argument("--all", action="store_true")
    y.add_argument("-o", "--output")

    n = sub.add_parser("sniff", help="capture and decode packets (needs root)")
    n.add_argument("-i", "--iface", help="interface, e.g. eth0")
    n.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    n.add_argument("--proto", choices=["tcp", "udp", "icmp"])
    n.add_argument("--port", type=int)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command in ("scan", "syn"):
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        print(f"[*] {ETHICS}")
        print(f"[*] Scanning {args.host} ({len(ports)} ports, {"SYN" if args.command == "syn" else "connect"} scan)")
        start = time.perf_counter()
        if args.command == "scan":
            results = scan(args.host, ports, args.timeout, args.workers, args.banner)
        else:
            from .synscan import syn_scan
            results = syn_scan(args.host, ports, args.timeout)
        _print_results(results, args.all)
        print(f"[*] Done in {time.perf_counter() - start:.2f}s")
        if args.output:
            _write_json(args.output, args.host, results)
        return 0

    if args.command == "sniff":
        from .sniffer import sniff
        try:
            n = sniff(args.iface, args.count, args.proto, args.port)
        except PermissionError:
            print("error: sniffing needs root/Administrator (try sudo)", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print()
            return 0
        print(f"[*] Captured {n} packets")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
