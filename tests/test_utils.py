"""Offline unit tests for validation, XML parsing, discovery, port scan, service detection, and reporting."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from recon.discovery import DiscoveryError, discover_hosts, parse_discovery_xml
from recon.main import (
    format_discovery_report,
    format_port_scan_report,
    format_service_scan_report,
    main,
)
from recon.reporting import save_report
from recon.scanner import (
    PortResult,
    ScanError,
    detect_services,
    parse_port_scan_xml,
    parse_service_scan_xml,
    scan_ports,
)
from recon.utils import sort_ip_addresses, validate_host_target, validate_ports, validate_target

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

SAMPLE_PORT_SCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed" reason="conn-refused"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

SAMPLE_SERVICE_SCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="https" product="nginx"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1"/>
      </port>
      <port protocol="tcp" portid="5000">
        <state state="open" reason="syn-ack"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed" reason="conn-refused"/>
        <service name="telnet"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

EMPTY_PORT_SCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="filtered" reason="no-response"/>
      </port>
    </ports>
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


class TestValidateHostTarget(unittest.TestCase):
    def test_valid_ipv4_and_ipv6(self) -> None:
        self.assertEqual(validate_host_target("192.168.1.1"), ("192.168.1.1", False))
        self.assertEqual(validate_host_target("::1"), ("::1", True))

    def test_valid_hostnames(self) -> None:
        self.assertEqual(validate_host_target("localhost"), ("localhost", False))
        self.assertEqual(validate_host_target("Router.Local."), ("router.local", False))

    def test_invalid_host_targets(self) -> None:
        for bad in (
            "",
            "   ",
            "192.168.1.0/24",
            "999.1.1.1",
            "-bad.local",
            "bad..local",
            "192.168.1.1; rm -rf /",
            "router.local/path",
        ):
            with self.subTest(target=bad):
                with self.assertRaises(ValueError):
                    validate_host_target(bad)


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


class TestPortScanner(unittest.TestCase):
    def test_parse_port_scan_xml_sorts_and_preserves_states(self) -> None:
        results = parse_port_scan_xml(SAMPLE_PORT_SCAN_XML)
        self.assertEqual(
            results,
            [(22, "open"), (23, "closed"), (80, "open"), (443, "open")],
        )

    def test_parse_service_scan_xml_handles_optional_fields(self) -> None:
        results = parse_service_scan_xml(SAMPLE_SERVICE_SCAN_XML)
        self.assertEqual(
            results,
            [
                PortResult(port=22, state="open", service="ssh", version="OpenSSH 9.6p1"),
                PortResult(port=23, state="closed", service="telnet", version=""),
                PortResult(port=443, state="open", service="https", version="nginx"),
                PortResult(port=5000, state="open", service="unknown", version=""),
            ],
        )

    def test_parse_port_scan_invalid_xml_raises(self) -> None:
        with self.assertRaises(ScanError):
            parse_port_scan_xml("<nmaprun><broken>")

    def test_parse_port_scan_empty_output_raises(self) -> None:
        with self.assertRaises(ScanError):
            parse_port_scan_xml("   ")

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_runs_expected_tcp_connect_command(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=SAMPLE_PORT_SCAN_XML, stderr=""
        )
        target, results = scan_ports("192.168.1.1")
        self.assertEqual(target, "192.168.1.1")
        self.assertEqual(
            results,
            [(22, "open"), (23, "closed"), (80, "open"), (443, "open")],
        )
        mock_run.assert_called_once_with(
            ["/opt/homebrew/bin/nmap", "-sT", "--top-ports", "100", "-oX", "-", "192.168.1.1"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_runs_expected_service_detection_command(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=SAMPLE_SERVICE_SCAN_XML, stderr=""
        )
        target, results = detect_services("192.168.1.1")
        self.assertEqual(target, "192.168.1.1")
        self.assertEqual(results[0].service, "ssh")
        self.assertEqual(results[0].version, "OpenSSH 9.6p1")
        mock_run.assert_called_once_with(
            [
                "/opt/homebrew/bin/nmap",
                "-sT",
                "-sV",
                "--top-ports",
                "100",
                "-oX",
                "-",
                "192.168.1.1",
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_adds_dash_6_for_ipv6_port_scan(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=EMPTY_PORT_SCAN_XML, stderr=""
        )
        scan_ports("::1")
        args_sent = mock_run.call_args.args[0]
        self.assertEqual(
            args_sent,
            ["/opt/homebrew/bin/nmap", "-6", "-sT", "--top-ports", "100", "-oX", "-", "::1"],
        )

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch(
        "recon.scanner.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="nmap", timeout=5),
    )
    def test_port_scan_handles_timeout(self, _mock_run: MagicMock, _mock_nmap: MagicMock) -> None:
        with self.assertRaises(ScanError):
            scan_ports("192.168.1.1", timeout=5)

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_port_scan_handles_nonzero_exit(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="Failed to resolve"
        )
        with self.assertRaises(ScanError):
            scan_ports("nonexistent.invalid")

    @patch("recon.scanner.find_nmap", side_effect=FileNotFoundError("Nmap not found"))
    def test_port_scan_handles_missing_nmap(self, _mock_nmap: MagicMock) -> None:
        with self.assertRaises(ScanError):
            scan_ports("192.168.1.1")


class TestReporting(unittest.TestCase):
    def test_save_txt_report_sanitizes_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = save_report(
                operation="discover",
                target="192.168.1.0/24",
                text_report="Sample report",
                results=["192.168.1.1"],
                fmt="txt",
                reports_dir=tmpdir,
            )
            self.assertEqual(path.suffix, ".txt")
            self.assertTrue(path.name.startswith("discover_192_168_1_0_24_"))
            self.assertEqual(path.read_text(encoding="utf-8"), "Sample report\n")

    def test_save_json_report_writes_structured_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = save_report(
                operation="services",
                target="192.168.1.1",
                text_report="Ignored for json",
                results=[{"port": 22, "state": "open", "service": "ssh", "version": "OpenSSH"}],
                fmt="json",
                reports_dir=tmpdir,
            )
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["operation"], "services")
            self.assertEqual(payload["target"], "192.168.1.1")
            self.assertEqual(payload["count"], 1)
            self.assertEqual(payload["results"][0]["service"], "ssh")
            self.assertIn("timestamp_utc", payload)

    def test_save_report_rejects_invalid_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(ValueError):
                save_report("scan", "192.168.1.1", "x", [], fmt="xml", reports_dir=tmpdir)


class TestCLI(unittest.TestCase):
    @patch(
        "recon.main.discover_hosts",
        return_value=("192.168.1.0/24", ["192.168.1.1", "192.168.1.2"]),
    )
    def test_cli_discover_success(self, _mock_discover: MagicMock) -> None:
        self.assertEqual(main(["discover", "--target", "192.168.1.0/24"]), 0)

    @patch("recon.main.save_report", return_value=Path("reports/discover_mock.json"))
    @patch(
        "recon.main.discover_hosts",
        return_value=("192.168.1.0/24", ["192.168.1.1"]),
    )
    def test_cli_discover_save_json(
        self, _mock_discover: MagicMock, mock_save: MagicMock
    ) -> None:
        self.assertEqual(main(["discover", "--target", "192.168.1.0/24", "--save", "json"]), 0)
        mock_save.assert_called_once()
        self.assertEqual(mock_save.call_args.args[4], "json")

    def test_cli_discover_invalid_target_returns_1(self) -> None:
        self.assertEqual(main(["discover", "--target", "bad-target"]), 1)

    @patch(
        "recon.main.scan_ports",
        return_value=("192.168.1.1", [(22, "open"), (23, "closed"), (80, "open"), (443, "open")]),
    )
    def test_cli_scan_success(self, _mock_scan: MagicMock) -> None:
        self.assertEqual(main(["scan", "--target", "192.168.1.1"]), 0)

    def test_cli_scan_invalid_target_returns_1(self) -> None:
        self.assertEqual(main(["scan", "--target", "192.168.1.0/24"]), 1)

    @patch(
        "recon.main.detect_services",
        return_value=(
            "192.168.1.1",
            [
                PortResult(port=22, state="open", service="ssh", version="OpenSSH 9.6p1"),
                PortResult(port=23, state="closed", service="telnet", version=""),
                PortResult(port=5000, state="open", service="unknown", version=""),
            ],
        ),
    )
    def test_cli_services_success(self, _mock_services: MagicMock) -> None:
        self.assertEqual(main(["services", "--target", "192.168.1.1"]), 0)

    def test_cli_services_invalid_target_returns_1(self) -> None:
        self.assertEqual(main(["services", "--target", "192.168.1.0/24"]), 1)

    def test_report_format_zero_hosts(self) -> None:
        report = format_discovery_report("192.168.1.0/24", [])
        self.assertIn("No live hosts detected.", report)
        self.assertIn("Total hosts detected: 0", report)

    def test_port_scan_report_format_open_only(self) -> None:
        report = format_port_scan_report(
            "192.168.1.1", [(22, "open"), (23, "closed"), (80, "open"), (443, "open")]
        )
        self.assertIn("Operation: Port Scan", report)
        self.assertIn("22        OPEN", report)
        self.assertIn("80        OPEN", report)
        self.assertIn("443       OPEN", report)
        self.assertNotIn("23        ", report)
        self.assertIn("Total open ports: 3", report)

    def test_port_scan_report_format_zero_open(self) -> None:
        report = format_port_scan_report("192.168.1.1", [(22, "filtered")])
        self.assertIn("No open ports detected.", report)
        self.assertIn("Total open ports: 0", report)

    def test_service_scan_report_format(self) -> None:
        report = format_service_scan_report(
            "192.168.1.1",
            [
                PortResult(port=22, state="open", service="ssh", version="OpenSSH 9.6p1"),
                PortResult(port=23, state="closed", service="telnet", version=""),
                PortResult(port=5000, state="open", service="unknown", version=""),
            ],
        )
        self.assertIn("Operation: Service Detection", report)
        self.assertIn("ssh", report)
        self.assertIn("OpenSSH 9.6p1", report)
        self.assertIn("unknown", report)
        self.assertNotIn("telnet", report)
        self.assertIn("Total open ports: 2", report)


class TestValidatePorts(unittest.TestCase):
    def test_valid_ports(self) -> None:
        self.assertEqual(validate_ports([1, 22, 443, 65535]), [1, 22, 443, 65535])

    def test_rejects_empty_list(self) -> None:
        with self.assertRaises(ValueError):
            validate_ports([])

    def test_rejects_out_of_range_ports(self) -> None:
        for bad in ([0], [-1], [65536], [80, 70000]):
            with self.subTest(ports=bad):
                with self.assertRaises(ValueError):
                    validate_ports(bad)

    def test_rejects_duplicates(self) -> None:
        with self.assertRaises(ValueError):
            validate_ports([22, 80, 22])

    def test_rejects_non_integers_and_booleans(self) -> None:
        for bad in (["80"], [80.5], [True], [None]):
            with self.subTest(ports=bad):
                with self.assertRaises(ValueError):
                    validate_ports(bad)  # type: ignore[arg-type]

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_scan_ports_passes_validated_custom_ports(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=SAMPLE_PORT_SCAN_XML, stderr=""
        )
        scan_ports("192.168.1.1", ports=[22, 443])
        args_sent = mock_run.call_args.args[0]
        self.assertEqual(
            args_sent,
            ["/opt/homebrew/bin/nmap", "-sT", "-p", "22,443", "-oX", "-", "192.168.1.1"],
        )

    @patch("recon.scanner.find_nmap", return_value="/opt/homebrew/bin/nmap")
    @patch("recon.scanner.subprocess.run")
    def test_scan_ports_rejects_invalid_ports_before_calling_nmap(
        self, mock_run: MagicMock, _mock_nmap: MagicMock
    ) -> None:
        with self.assertRaises(ValueError):
            scan_ports("192.168.1.1", ports=[80, 80])
        mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
