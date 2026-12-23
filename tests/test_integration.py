"""Real Nmap integration tests verifying end-to-end XML parsing on localhost."""

from __future__ import annotations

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


@unittest.skipUnless(_nmap_available(), "Nmap executable not found on this system.")
class TestNmapIntegration(unittest.TestCase):
    """Runs safe, real Nmap scans against loopback (127.0.0.1) to verify XML parsing."""

    def test_discover_hosts_parses_real_nmap_xml(self) -> None:
        target, hosts = discover_hosts("127.0.0.1", timeout=30)
        self.assertEqual(target, "127.0.0.1/32")
        self.assertIsInstance(hosts, list)
        for ip in hosts:
            self.assertIsInstance(ip, str)

    def test_scan_ports_parses_real_nmap_xml(self) -> None:
        target, port_states = scan_ports("127.0.0.1", timeout=30)
        self.assertEqual(target, "127.0.0.1")
        self.assertIsInstance(port_states, list)
        for port, state in port_states:
            self.assertIsInstance(port, int)
            self.assertIsInstance(state, str)


if __name__ == "__main__":
    unittest.main()
