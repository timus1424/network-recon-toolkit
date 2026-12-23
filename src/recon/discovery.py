"""Host discovery module using Nmap ping scan (-sn) with XML output."""

from __future__ import annotations

import subprocess
import xml.etree.ElementTree as ET

from recon.utils import find_nmap, sort_ip_addresses, validate_target


class DiscoveryError(Exception):
    """Raised when host discovery fails to execute or parse Nmap output."""


def parse_discovery_xml(xml_output: str) -> list[str]:
    """Parse Nmap XML output and return live IPv4/IPv6 host addresses."""
    if not xml_output or not xml_output.strip():
        raise DiscoveryError("Nmap returned empty XML output.")

    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError as exc:
        raise DiscoveryError(f"Failed to parse Nmap XML output: {exc}") from exc

    live_hosts: list[str] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        for address in host.findall("address"):
            if address.get("addrtype") in {"ipv4", "ipv6"}:
                addr = address.get("addr")
                if addr:
                    live_hosts.append(addr)

    return sort_ip_addresses(live_hosts)


def discover_hosts(target: str, timeout: int = 60) -> tuple[str, list[str]]:
    """Run Nmap host discovery (-sn -oX -) against a validated IP or CIDR target.

    Returns a tuple of (normalized_target, sorted_live_host_ips).
    """
    network = validate_target(target)
    target_str = str(network)

    try:
        nmap_path = find_nmap()
    except FileNotFoundError as exc:
        raise DiscoveryError(str(exc)) from exc

    cmd = [nmap_path]
    if network.version == 6:
        cmd.append("-6")
    cmd.extend(["-sn", "-oX", "-", target_str])

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DiscoveryError(
            f"Nmap scan timed out after {timeout} seconds for target '{target_str}'."
        ) from exc
    except OSError as exc:
        raise DiscoveryError(f"Failed to execute Nmap: {exc}") from exc

    if result.returncode != 0:
        details = (result.stderr or result.stdout or "Unknown Nmap error.").strip()
        raise DiscoveryError(f"Nmap exited with error code {result.returncode}: {details}")

    hosts = parse_discovery_xml(result.stdout)
    return target_str, hosts
