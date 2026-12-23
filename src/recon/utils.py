"""Validation and environment helper utilities."""

from __future__ import annotations

import ipaddress
import os
import shutil

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

FALLBACK_NMAP_PATHS = (
    "/opt/homebrew/bin/nmap",
    "/usr/local/bin/nmap",
)


def validate_target(target: str) -> IPNetwork:
    """Validate and normalize an IPv4/IPv6 address or CIDR network.

    Accepts single IPs (e.g. '192.168.1.5', '::1') and CIDR ranges
    (e.g. '192.168.1.0/24', '2001:db8::/120'). Non-strict mode normalizes
    host bits (e.g. '192.168.1.5/24' -> '192.168.1.0/24').
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target cannot be empty. Provide an IP address or CIDR range.")

    cleaned = target.strip()
    try:
        return ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(
            f"Invalid target '{cleaned}'. Expected an IPv4/IPv6 address or CIDR network "
            "(for example, 192.168.1.1 or 192.168.1.0/24)."
        ) from exc


def find_nmap() -> str:
    """Locate the Nmap executable on the system."""
    nmap_path = shutil.which("nmap")
    if nmap_path:
        return nmap_path

    for candidate in FALLBACK_NMAP_PATHS:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate

    raise FileNotFoundError(
        "Nmap executable not found. Install Nmap (e.g. 'brew install nmap') "
        "and ensure it is available on your PATH."
    )


def sort_ip_addresses(ips: list[str]) -> list[str]:
    """Return unique IP addresses sorted numerically (IPv4 first, then IPv6)."""
    unique = {ipaddress.ip_address(ip) for ip in ips}
    return [str(ip) for ip in sorted(unique, key=lambda addr: (addr.version, int(addr)))]
