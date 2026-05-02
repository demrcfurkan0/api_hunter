#!/usr/bin/env python3
"""
api-hunter — OWASP API Top 10 Security Scanner
Author: Furkan Demirci (7urky)
"""

import argparse
import sys
import os

from api_hunter.core.scanner import Scanner
from api_hunter.core.config import ScanConfig
from api_hunter.reporter.terminal import TerminalReporter


ALL_MODULES = [
    "bola", "auth", "mass_assign", "rate_limit",
    "jwt", "injection", "ssrf", "bfla", "info_leak",
]


class _SuppressedHelpParser(argparse.ArgumentParser):
    """Custom parser that shows our rich help instead of argparse default."""

    def print_help(self, file=None):
        reporter = TerminalReporter()
        reporter.print_help()

    def error(self, message):
        self.print_help()
        self.exit(2, f"\n  ❌  Error: {message}\n\n")


def parse_args():
    parser = _SuppressedHelpParser(
        prog="api-hunter",
        description="OWASP API Top 10 Security Scanner",
        add_help=False,
    )

    parser.add_argument("-u", "--url", help="Target base URL")
    parser.add_argument("-m", "--modules", nargs="+",
                        choices=ALL_MODULES,
                        default=None, help="Modules to run (default: all)")
    parser.add_argument("--all", action="store_true", help="Run all modules (default)")
    parser.add_argument("--swagger", metavar="FILE", help="OpenAPI/Swagger JSON spec file")
    parser.add_argument("-H", "--header", action="append", metavar="Header:Value",
                        help="Custom headers (can be used multiple times)")
    parser.add_argument("-t", "--token", help="Bearer token for authenticated scans")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout seconds (default: 10)")
    parser.add_argument("--delay", type=float, default=0.3, help="Delay between requests (default: 0.3s)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--help", "-h", action="store_true", help="Show help message")
    parser.add_argument("--version", action="store_true", help="Show version")

    args = parser.parse_args()

    # Handle --help
    if args.help:
        reporter = TerminalReporter()
        reporter.print_help()
        sys.exit(0)

    # Handle --version
    if args.version:
        from api_hunter import __version__
        print(f"api-hunter v{__version__}")
        sys.exit(0)

    # Validate required URL
    if not args.url:
        parser.print_help()
        print("\n  ❌  Error: -u/--url is required.\n")
        sys.exit(2)

    return args


def build_config(args) -> ScanConfig:
    headers = {}
    if args.header:
        for h in args.header:
            if ":" in h:
                key, val = h.split(":", 1)
                headers[key.strip()] = val.strip()
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"

    if args.modules is None or args.all:
        modules = list(ALL_MODULES)
    else:
        modules = args.modules

    return ScanConfig(
        target_url=args.url.rstrip("/"),
        modules=modules,
        headers=headers,
        swagger_file=args.swagger,
        timeout=args.timeout,
        delay=args.delay,
        verbose=args.verbose,
    )


def main():
    # Enable UTF-8 output on Windows
    if sys.platform == "win32":
        os.system("")  # Enable ANSI escape codes on Windows terminal
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    args = parse_args()
    config = build_config(args)

    reporter = TerminalReporter(verbose=config.verbose)
    reporter.banner()
    reporter.print_config(config)

    scanner = Scanner(config, reporter)
    results = scanner.run()

    reporter.print_summary(results)
    sys.exit(0 if results.critical_count == 0 else 1)


if __name__ == "__main__":
    main()