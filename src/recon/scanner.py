"""Port scanning module using Nmap TCP connect scan (-sT) with XML output."""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from recon.utils import find_nmap, validate_host_target


class ScanError(Exception):
    """Raised when a port scan fails to execute or parse Nmap output."""


def parse_port_scan_xml(xml_output: str) -> list[tuple[int, str]]:
    """Parse Nmap XML output and return sorted (port_number, state) tuples."""
    if not xml_output or not xml_output.strip():
        raise ScanError("Nmap returned empty XML output.")

    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as exc:
        raise ScanError(f"Failed to parse Nmap XML output: {exc}") from exc

    results: dict[int, str] = {}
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

            results[port_num] = state.lower()

    return sorted(results.items(), key=lambda item: item[0])


def scan_ports(target: str, timeout: int = 60) -> tuple[str, list[tuple[int, str]]]:
    """Run Nmap TCP connect scan (-sT --top-ports 100 -oX -) against a target.

    Returns a tuple of (normalized_target, sorted_port_states).
    """
    normalized_target, is_ipv6 = validate_host_target(target)

    try:
        nmap_path = find_nmap()
    except FileNotFoundError as exc:
        raise ScanError(str(exc)) from exc

    cmd = [nmap_path]
    if is_ipv6:
        cmd.append("-6")
    cmd.extend(["-sT", "--top-ports", "100", "-oX", "-", normalized_target])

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

    port_states = parse_port_scan_xml(result.stdout)
    return normalized_target, port_states
