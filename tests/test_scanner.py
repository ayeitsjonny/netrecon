"""Scan a tiny server we start on localhost, so the tests never touch the internet."""

import socket
import threading

from netrecon.scanner import CLOSED, OPEN, scan, scan_port


def start_server(banner=b"SSH-2.0-TestServer\r\n"):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.sendall(banner)
            except OSError:
                pass
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv, port


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_open_port_with_banner():
    srv, port = start_server()
    try:
        r = scan_port("127.0.0.1", port, timeout=1, grab_banner=True)
        assert r.state == OPEN
        assert r.banner == "SSH-2.0-TestServer"
    finally:
        srv.close()


def test_closed_port():
    assert scan_port("127.0.0.1", free_port(), timeout=1).state == CLOSED


def test_threaded_scan_sorted():
    srv, port = start_server()
    closed = free_port()
    try:
        results = scan("localhost", [closed, port], timeout=1, workers=4)
        assert [r.port for r in results] == sorted([closed, port])
        states = {r.port: r.state for r in results}
        assert states[port] == OPEN and states[closed] == CLOSED
    finally:
        srv.close()
