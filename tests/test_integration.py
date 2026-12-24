"""Real Nmap integration tests verifying end-to-end XML parsing on localhost."""

from __future__ import annotations

import socketserver
import threading
import unittest

from recon.discovery import discover_hosts
from recon.scanner import scan_ports
from recon.utils import find_nmap


def _nmap_available() -> bool:
    try:
        find_nmap()
        return True
    except FileNotFoundError:
        return False


class _QuietTCPHandler(socketserver.BaseRequestHandler):
    """Minimal TCP handler that accepts and immediately closes test connections."""

    def handle(self) -> None:
        pass


@unittest.skipUnless(_nmap_available(), "Nmap executable not found on this system.")
class TestNmapIntegration(unittest.TestCase):
    """Runs safe, real Nmap scans against loopback (127.0.0.1) with strong assertions."""

    def test_discover_hosts_finds_loopback(self) -> None:
        target, hosts = discover_hosts("127.0.0.1", timeout=30)
        self.assertEqual(target, "127.0.0.1/32")
        self.assertIn("127.0.0.1", hosts)

    def test_scan_ports_detects_temporary_local_tcp_server(self) -> None:
        server = socketserver.TCPServer(("127.0.0.1", 0), _QuietTCPHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target, port_states = scan_ports("127.0.0.1", timeout=30, ports=[port])
            self.assertEqual(target, "127.0.0.1")
            self.assertIn((port, "open"), port_states)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
