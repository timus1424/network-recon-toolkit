"""Command-line entry point for the Network Recon Toolkit."""

from __future__ import annotations

import argparse
import sys

from recon.discovery import DiscoveryError, discover_hosts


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


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "discover":
        if args.timeout <= 0:
            print("[!] Error: --timeout must be a positive integer.", file=sys.stderr)
            return 1
        try:
            normalized_target, hosts = discover_hosts(args.target, timeout=args.timeout)
        except (ValueError, DiscoveryError) as exc:
            print(f"[!] Error: {exc}", file=sys.stderr)
            return 1

        print(format_discovery_report(normalized_target, hosts))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
