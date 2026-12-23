"""Offline unit tests for target validation, XML parsing, and host discovery."""

from __future__ import annotations

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from recon.discovery import DiscoveryError, discover_hosts, parse_discovery_xml
from recon.main import format_discovery_report, main
from recon.utils import sort_ip_addresses, validate_target

SAMPLE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.10" addrtype="ipv4"/>
  </host>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="192.168.1.8" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.2" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
  </host>
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
  </host>
</nmaprun>
"""

EMPTY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="down" reason="no-response"/>
    <address addr="192.168.1.50" addrtype="ipv4"/>
  </host>
</nmaprun>
"""


class TestValidateTarget(unittest.TestCase):
    def test_valid_ipv4_single(self) -> None:
        self.assertEqual(str(validate_target("192.168.1.5")), "192.168.1.5/32")

    def test_valid_ipv4_cidr_and_normalization(self) -> None:
        self.assertEqual(str(validate_target("192.168.1.0/24")), "192.168.1.0/24")
        self.assertEqual(str(validate_target("192.168.1.5/24")), "192.168.1.0/24")

    def test_valid_ipv6(self) -> None:
        self.assertEqual(str(validate_target("::1")), "::1/128")
        self.assertEqual(str(validate_target("2001:db8::/120")), "2001:db8::/120")

    def test_invalid_targets(self) -> None:
        for bad in ("", "   ", "999.1.1.1", "not-an-ip", "192.168.1.1; rm -rf /"):
            with self.subTest(target=bad):
                with self.assertRaises(ValueError):
                    validate_target(bad)


class TestDiscoveryParsing(unittest.TestCase):
    def test_parse_filters_down_hosts_and_macs_and_sorts(self) -> None:
        hosts = parse_discovery_xml(SAMPLE_XML)
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2", "192.168.1.10"])

    def test_parse_zero_live_hosts(self) -> None:
        self.assertEqual(parse_discovery_xml(EMPTY_XML), [])

    def test_parse_invalid_xml_raises(self) -> None:
        with self.assertRaises(DiscoveryError):
            parse_discovery_xml("<nmaprun><broken>")

    def test_parse_empty_output_raises(self) -> None:
        with self.assertRaises(DiscoveryError):
            parse_discovery_xml("   ")

    def test_sort_mixed_ipv4_and_ipv6(self) -> None:
        self.assertEqual(
            sort_ip_addresses(["::1", "192.168.1.10", "192.168.1.2"]),
            ["192.168.1.2", "192.168.1.10", "::1"],
        )


class TestDiscoverHosts(unittest.TestCase):
    @patch("recon.discovery.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.discovery.subprocess.run")
    def test_runs_expected_ipv4_command(self, mock_run: MagicMock, _mock_nmap: MagicMock) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=SAMPLE_XML, stderr=""
        )
        target, hosts = discover_hosts("192.168.1.0/24")
        self.assertEqual(target, "192.168.1.0/24")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2", "192.168.1.10"])
        mock_run.assert_called_once_with(
            ["/opt/homebrew/bin/nmap", "-sn", "-oX", "-", "192.168.1.0/24"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    @patch("recon.discovery.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.discovery.subprocess.run")
    def test_adds_dash_6_for_ipv6(self, mock_run: MagicMock, _mock_nmap: MagicMock) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=EMPTY_XML, stderr=""
        )
        discover_hosts("::1")
        args_sent = mock_run.call_args.args[0]
        self.assertEqual(args_sent, ["/opt/homebrew/bin/nmap", "-6", "-sn", "-oX", "-", "::1/128"])

    @patch("recon.discovery.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.discovery.subprocess.run")
    def test_handles_nmap_nonzero_exit(self, mock_run: MagicMock, _mock_nmap: MagicMock) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Permission denied"
        )
        with self.assertRaises(DiscoveryError):
            discover_hosts("192.168.1.0/24")

    @patch("recon.discovery.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch(
        "recon.discovery.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="nmap", timeout=5),
    )
    def test_handles_timeout(self, _mock_run: MagicMock, _mock_nmap: MagicMock) -> None:
        with self.assertRaises(DiscoveryError):
            discover_hosts("192.168.1.0/24", timeout=5)

    @patch("recon.discovery.find_nmap", side_effect=FileNotFoundError("Nmap not found"))
    def test_handles_missing_nmap(self, _mock_nmap: MagicMock) -> None:
        with self.assertRaises(DiscoveryError):
            discover_hosts("192.168.1.0/24")


class TestCLI(unittest.TestCase):
    @patch("recon.main.discover_hosts", return_value=("192.168.1.0/24", ["192.168.1.1", "192.168.1.2"]))
    def test_cli_success(self, _mock_discover: MagicMock) -> None:
        self.assertEqual(main(["discover", "--target", "192.168.1.0/24"]), 0)

    def test_cli_invalid_target_returns_1(self) -> None:
        self.assertEqual(main(["discover", "--target", "bad-target"]), 1)

    def test_report_format_zero_hosts(self) -> None:
        report = format_discovery_report("192.168.1.0/24", [])
        self.assertIn("No live hosts detected.", report)
        self.assertIn("Total hosts detected: 0", report)


if __name__ == "__main__":
    unittest.main()
