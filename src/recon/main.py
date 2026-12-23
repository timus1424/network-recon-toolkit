"""Command-line entry point for the Network Recon Toolkit."""

from __future__ import annotations

import argparse
import sys

from recon.discovery import DiscoveryError, discover_hosts
from recon.scanner import PortResult, ScanError, detect_services, scan_ports


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="recon",
        description="Network Recon Toolkit — modular network reconnaissance CLI.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    discover_parser = subparsers.add_parser(
        "discover",
        help="Discover live hosts on an IP address or CIDR network using Nmap (-sn).",
    )
    discover_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4/IPv6 address or CIDR network (e.g. 192.168.1.0/24).",
    )
    discover_parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Maximum seconds to wait for Nmap to finish (default: 60).",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan the top 100 TCP ports on an IP address or hostname using Nmap (-sT).",
    )
    scan_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4/IPv6 address or hostname (e.g. 192.168.1.1 or router.local).",
    )
    scan_parser.add_argument(
        "--timeout",
        type=int,
        default=60,
        help="Maximum seconds to wait for Nmap to finish (default: 60).",
    )

    services_parser = subparsers.add_parser(
        "services",
        help="Detect services and versions on open top-100 TCP ports using Nmap (-sT -sV).",
    )
    services_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4/IPv6 address or hostname (e.g. 192.168.1.1 or router.local).",
    )
    services_parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="Maximum seconds to wait for Nmap to finish (default: 120).",
    )

    return parser


def format_discovery_report(target: str, hosts: list[str]) -> str:
    """Format discovered hosts into a readable terminal report."""
    lines = [
        "========================================",
        "       NETWORK RECON TOOLKIT",
        "========================================",
        "",
        "Operation: Host Discovery",
        f"Target: {target}",
        "",
        "[+] Starting host discovery...",
        "",
    ]

    if hosts:
        lines.append("[+] Live hosts discovered:")
        lines.append("")
        lines.extend(hosts)
    else:
        lines.append("[-] No live hosts detected.")

    lines.extend(
        [
            "",
            "----------------------------------------",
            f"Total hosts detected: {len(hosts)}",
            "Scan completed successfully.",
            "----------------------------------------",
        ]
    )
    return "\n".join(lines)


def format_port_scan_report(target: str, port_states: list[tuple[int, str]]) -> str:
    """Format open ports from a TCP connect scan into a readable terminal report."""
    open_ports = [(port, state.upper()) for port, state in port_states if state == "open"]

    lines = [
        "========================================",
        "       NETWORK RECON TOOLKIT",
        "========================================",
        "",
        "Operation: Port Scan",
        f"Target: {target}",
        "",
        "[+] Starting TCP connect scan...",
        "",
    ]

    if open_ports:
        lines.append(f"{'PORT':<10}STATE")
        lines.append("---------------------")
        for port, state in open_ports:
            lines.append(f"{port:<10}{state}")
    else:
        lines.append("[-] No open ports detected.")

    lines.extend(
        [
            "",
            "----------------------------------------",
            f"Total open ports: {len(open_ports)}",
            "Scan completed successfully.",
            "----------------------------------------",
        ]
    )
    return "\n".join(lines)


def format_service_scan_report(target: str, port_results: list[PortResult]) -> str:
    """Format open ports and detected services/versions into a readable report."""
    open_ports = [item for item in port_results if item.state == "open"]

    lines = [
        "========================================",
        "       NETWORK RECON TOOLKIT",
        "========================================",
        "",
        "Operation: Service Detection",
        f"Target: {target}",
        "",
        "[+] Starting service/version detection...",
        "",
    ]

    if open_ports:
        lines.append(f"{'PORT':<8}{'STATE':<8}{'SERVICE':<14}VERSION")
        lines.append("--------------------------------------------------")
        for item in open_ports:
            version = item.version or "-"
            lines.append(f"{item.port:<8}{item.state.upper():<8}{item.service:<14}{version}")
    else:
        lines.append("[-] No open ports detected.")

    lines.extend(
        [
            "",
            "----------------------------------------",
            f"Total open ports: {len(open_ports)}",
            "Scan completed successfully.",
            "----------------------------------------",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("[!] Error: --timeout must be a positive integer.", file=sys.stderr)
        return 1

    if args.command == "discover":
        try:
            normalized_target, hosts = discover_hosts(args.target, timeout=args.timeout)
        except (ValueError, DiscoveryError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        print(format_discovery_report(normalized_target, hosts))
        return 0

    if args.command == "scan":
        try:
            normalized_target, port_states = scan_ports(args.target, timeout=args.timeout)
        except (ValueError, ScanError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        print(format_port_scan_report(normalized_target, port_states))
        return 0

    if args.command == "services":
        try:
            normalized_target, port_results = detect_services(args.target, timeout=args.timeout)
        except (ValueError, ScanError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        print(format_service_scan_report(normalized_target, port_results))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
