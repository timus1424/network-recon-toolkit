"""Validation and environment helper utilities."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

FALLBACK_NMAP_PATHS = (
    "/opt/homebrew/bin/nmap",
    "/usr/local/bin/nmap",
)

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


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


def validate_host_target(target: str) -> tuple[str, bool]:
    """Validate a single IPv4/IPv6 address or hostname for port scanning.

    Returns a tuple of (normalized_target, is_ipv6).
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target cannot be empty. Provide an IP address or hostname.")

    cleaned = target.strip()

    try:
        ip = ipaddress.ip_address(cleaned)
        return str(ip), ip.version == 6
    except ValueError:
        pass

    candidate = cleaned[:-1] if cleaned.endswith(".") else cleaned
    if (
        len(candidate) == 0
        or len(candidate) > 253
        or candidate.startswith("-")
        or any(ch.isdigit() is False and ch not in ".-" and not ch.isalpha() for ch in candidate)
    ):
        raise ValueError(
            f"Invalid target '{cleaned}'. Expected an IPv4/IPv6 address or valid hostname "
            "(for example, 192.168.1.1 or scanme.nmap.org)."
        )

    labels = candidate.split(".")
    if not all(_HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ValueError(
            f"Invalid target '{cleaned}'. Expected an IPv4/IPv6 address or valid hostname "
            "(for example, 192.168.1.1 or scanme.nmap.org)."
        )

    # Reject all-numeric dotted strings like "999.1.1.1" that failed IP parsing.
    if all(label.isdigit() for label in labels):
        raise ValueError(
            f"Invalid target '{cleaned}'. Expected a valid IPv4/IPv6 address or hostname."
        )

    return candidate.lower(), False


def validate_ports(ports: list[int]) -> list[int]:
    """Validate a sequence of unique integer TCP ports in the range 1..65535."""
    if not ports:
        raise ValueError("Ports list cannot be empty. Provide one or more ports (1-65535).")

    seen: set[int] = set()
    validated: list[int] = []
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError(f"Invalid port '{port!r}'. Port numbers must be integers.")
        if not 1 <= port <= 65535:
            raise ValueError(f"Invalid port {port}. Port numbers must be between 1 and 65535.")
        if port in seen:
            raise ValueError(f"Duplicate port {port} provided. Remove duplicate entries.")
        seen.add(port)
        validated.append(port)

    return validated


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
