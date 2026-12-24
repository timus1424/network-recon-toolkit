"""Port scanning and service/version detection using Nmap with XML output."""

from __future__ import annotations

from dataclasses import dataclass
import subprocess
import xml.etree.ElementTree as ET

from recon.utils import find_nmap, validate_host_target, validate_ports


class ScanError(Exception):
    """Raised when a port or service scan fails to execute or parse Nmap output."""


@dataclass(frozen=True)
class PortResult:
    """Structured result for a single scanned TCP port."""

    port: int
    state: str
    service: str = "unknown"
    version: str = ""


def parse_service_scan_xml(xml_output: str) -> list[PortResult]:
    """Parse Nmap XML output and return sorted PortResult records."""
    if not xml_output or not xml_output.strip():
        raise ScanError("Nmap returned empty XML output.")

    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as exc:
        raise ScanError(f"Failed to parse Nmap XML output: {exc}") from exc

    results: dict[int, PortResult] = {}
    for host in root.findall("host"):
        ports = host.find("ports")
        if ports is None:
            continue

        for port in ports.findall("port"):
            port_id = port.get("portid")
            state_el = port.find("state")
            if port_id is None or state_el is None:
                continue

            state = state_el.get("state")
            if not state:
                continue

            try:
                port_num = int(port_id)
            except ValueError as exc:
                raise ScanError(f"Invalid port number '{port_id}' in Nmap XML.") from exc

            service_el = port.find("service")
            service_name = "unknown"
            version_text = ""
            if service_el is not None:
                service_name = service_el.get("name") or "unknown"
                product = (service_el.get("product") or "").strip()
                version = (service_el.get("version") or "").strip()
                version_text = " ".join(part for part in (product, version) if part)

            results[port_num] = PortResult(
                port=port_num,
                state=state.lower(),
                service=service_name,
                version=version_text,
            )

    return [results[port] for port in sorted(results)]


def parse_port_scan_xml(xml_output: str) -> list[tuple[int, str]]:
    """Parse Nmap XML output and return sorted (port_number, state) tuples."""
    return [(item.port, item.state) for item in parse_service_scan_xml(xml_output)]


def _run_nmap_port_scan(
    target: str,
    timeout: int,
    with_services: bool,
    ports: list[int] | None = None,
) -> tuple[str, str]:
    """Validate target/ports and execute Nmap -sT (optionally with -sV) returning raw XML."""
    normalized_target, is_ipv6 = validate_host_target(target)
    validated_ports = validate_ports(ports) if ports is not None else None

    try:
        nmap_path = find_nmap()
    except FileNotFoundError as exc:
        raise ScanError(str(exc)) from exc

    cmd = [nmap_path]
    if is_ipv6:
        cmd.append("-6")
    cmd.append("-sT")
    if with_services:
        cmd.append("-sV")
    if validated_ports is not None:
        port_spec = ",".join(str(port) for port in validated_ports)
        cmd.extend(["-p", port_spec])
    else:
        cmd.extend(["--top-ports", "100"])
    cmd.extend(["-oX", "-", normalized_target])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(
            f"Nmap scan timed out after {timeout} seconds for target '{normalized_target}'."
        ) from exc
    except OSError as exc:
        raise ScanError(f"Failed to execute Nmap: {exc}") from exc

    if result.returncode != 0:
        details = (result.stderr or result.stdout or "Unknown Nmap error.").strip()
        raise ScanError(f"Nmap exited with error code {result.returncode}: {details}")

    return normalized_target, result.stdout


def scan_ports(
    target: str,
    timeout: int = 60,
    ports: list[int] | None = None,
) -> tuple[str, list[tuple[int, str]]]:
    """Run Nmap TCP connect scan (-sT) against a target."""
    normalized_target, xml_output = _run_nmap_port_scan(
        target, timeout, with_services=False, ports=ports
    )
    return normalized_target, parse_port_scan_xml(xml_output)


def detect_services(target: str, timeout: int = 120) -> tuple[str, list[PortResult]]:
    """Run Nmap service/version detection (-sT -sV --top-ports 100 -oX -)."""
    normalized_target, xml_output = _run_nmap_port_scan(target, timeout, with_services=True)
    return normalized_target, parse_service_scan_xml(xml_output)
