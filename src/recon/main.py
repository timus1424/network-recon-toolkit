"""Command-line entry point for the Network Recon Toolkit."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import sys

from recon.discovery import DiscoveryError, discover_hosts
from recon.reporting import SUPPORTED_FORMATS, save_report
from recon.scanner import PortResult, ScanError, detect_services, scan_ports


def _add_common_options(parser: argparse.ArgumentParser, default_timeout: int) -> None:
    """Attach --timeout and --save options shared by all subcommands."""
    parser.add_argument(
        "--timeout",
        type=int,
        default=default_timeout,
        help=f"Maximum seconds to wait for Nmap to finish (default: {default_timeout}).",
    )
    parser.add_argument(
        "--save",
        choices=SUPPORTED_FORMATS,
        help="Optionally save the report to reports/ as txt or json.",
    )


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
    _add_common_options(discover_parser, default_timeout=60)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan the top 100 TCP ports on an IP address or hostname using Nmap (-sT).",
    )
    scan_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4/IPv6 address or hostname (e.g. 192.168.1.1 or router.local).",
    )
    _add_common_options(scan_parser, default_timeout=60)

    services_parser = subparsers.add_parser(
        "services",
        help="Detect services and versions on open top-100 TCP ports using Nmap (-sT -sV).",
    )
    services_parser.add_argument(
        "--target",
        required=True,
        help="Target IPv4/IPv6 address or hostname (e.g. 192.168.1.1 or router.local).",
    )
    _add_common_options(services_parser, default_timeout=120)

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

        report = format_discovery_report(normalized_target, hosts)
        print(report)
        if args.save:
            saved_path = save_report("discover", normalized_target, report, hosts, args.save)
            print(f"\n[+] Report saved to: {saved_path}")
        return 0

    if args.command == "scan":
        try:
            normalized_target, port_states = scan_ports(args.target, timeout=args.timeout)
        except (ValueError, ScanError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        report = format_port_scan_report(normalized_target, port_states)
        print(report)
        if args.save:
            open_results = [
                {"port": port, "state": state} for port, state in port_states if state == "open"
            ]
            saved_path = save_report("scan", normalized_target, report, open_results, args.save)
            print(f"\n[+] Report saved to: {saved_path}")
        return 0

    if args.command == "services":
        try:
            normalized_target, port_results = detect_services(args.target, timeout=args.timeout)
        except (ValueError, ScanError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        report = format_service_scan_report(normalized_target, port_results)
        print(report)
        if args.save:
            open_results = [asdict(item) for item in port_results if item.state == "open"]
            saved_path = save_report(
                "services", normalized_target, report, open_results, args.save
            )
            print(f"\n[+] Report saved to: {saved_path}")
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
