"""Rich-based terminal output with ASCII art banner."""

from __future__ import annotations

import shutil

from api_hunter.core.config import ScanConfig
from api_hunter.core.finding import Finding, ScanResults, Severity
from api_hunter.modules.base import BaseModule

try:
    from rich.console import Console
    from rich.markup import escape
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich import box
    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False
    Console = None  # type: ignore[misc, assignment]

    def escape(s: str) -> str:  # type: ignore[misc]
        return s


# ── Severity icons & colors ──────────────────────────────────────────────────

SEV_ICON = {
    Severity.CRITICAL: "💀",
    Severity.HIGH: "🔴",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "ℹ️",
}

SEV_COLOR = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}

# ── ASCII Art ─────────────────────────────────────────────────────────────────

ASCII_BANNER = r"""
    ___    ____  ____   __  ____  ___   ______________ 
   /   |  / __ \/  _/  / / / / / / / | / /_  __/ ____/ 
  / /| | / /_/ // /   / /_/ / / / /  |/ / / / / __/    
 / ___ |/ ____// /   / __  / /_/ / /|  / / / / /___    
/_/  |_/_/   /___/  /_/ /_/\____/_/ |_/ /_/ /_____/    
"""

PLAIN_BANNER = """
    ___    ____  ____   __  ____  ___   ______________
   /   |  / __ \\/  _/  / / / / / / / | / /_  __/ ____/
  / /| | / /_/ // /   / /_/ / / / /  |/ / / / / __/
 / ___ |/ ____// /   / __  / /_/ / /|  / / / / /___
/_/  |_/_/   /___/  /_/ /_/\\____/_/ |_/ /_/ /_____/
"""

TAGLINE = "OWASP API Top 10 Security Scanner"
AUTHOR = "by 7urky (Yusuf Furkan Demirci)"


# ── Module info for help display ──────────────────────────────────────────────

MODULE_INFO = [
    ("bola",        "API1:2023", "IDOR / Broken Object Level Authorization"),
    ("auth",        "API2:2023", "Auth bypass, default/weak credentials"),
    ("mass_assign", "API6:2023", "Mass assignment of privileged fields"),
    ("rate_limit",  "API4:2023", "Missing rate limiting / brute-force"),
    ("jwt",         "API2:2023", "JWT none-alg, weak HMAC secrets"),
    ("injection",   "API8:2023", "SQLi error leak, reflected XSS"),
    ("ssrf",        "API5:2023", "Server-Side Request Forgery"),
    ("bfla",        "API3:2023", "Broken Function Level Authorization"),
    ("info_leak",   "API9:2023", "Debug endpoints, sensitive data exposure"),
]


class TerminalReporter:
    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose
        self.console = Console(force_terminal=True) if HAS_RICH else None

    # ── Internal helpers ──────────────────────────────────────────────────

    def _print(self, *args: object, **kwargs: object) -> None:
        if self.console:
            self.console.print(*args, **kwargs)
        else:
            print(*args)

    def _rule(self, title: str = "") -> None:
        if self.console:
            self.console.rule(f"[bold cyan]{title}[/]" if title else "", style="dim")
        else:
            w = shutil.get_terminal_size((80, 24)).columns
            if title:
                pad = (w - len(title) - 4) // 2
                print(f"{'─' * pad} {title} {'─' * pad}")
            else:
                print("─" * w)

    # ── Banner ────────────────────────────────────────────────────────────

    def banner(self) -> None:
        if self.console:
            art = Text(ASCII_BANNER, style="bold red")
            self.console.print(art)
            self.console.print(
                f"  [bold cyan]{TAGLINE}[/]",
                justify="center",
            )
            self.console.print(
                f"  [dim]{AUTHOR}[/]",
                justify="center",
            )
            self.console.print()
        else:
            print(PLAIN_BANNER)
            print(f"  {TAGLINE}")
            print(f"  {AUTHOR}")
            print()

    # ── Help ──────────────────────────────────────────────────────────────

    def print_help(self) -> None:
        """Print a rich, colorful help screen with all available options."""
        self.banner()

        if self.console:
            # ── Usage ─────────────────────────────────────────────────
            self._rule("USAGE")
            self.console.print()
            self.console.print(
                "  [bold white]python main.py[/] [cyan]-u[/] <TARGET_URL> "
                "[dim]\\[options][/]"
            )
            self.console.print()

            # ── Options table ─────────────────────────────────────────
            self._rule("OPTIONS")
            self.console.print()
            opts = Table(
                show_header=True,
                header_style="bold cyan",
                box=box.SIMPLE_HEAVY,
                pad_edge=False,
                show_edge=False,
            )
            opts.add_column("Flag", style="green", min_width=22)
            opts.add_column("Description", style="white")
            opts.add_row("-u, --url URL",          "[bold]Target base URL[/] (required)")
            opts.add_row("-m, --modules M [M..]",  "Specific modules to run")
            opts.add_row("--all",                  "Run all modules [dim](default)[/]")
            opts.add_row("--swagger FILE",         "OpenAPI/Swagger JSON spec")
            opts.add_row("-H Header:Value",        "Custom header [dim](repeatable)[/]")
            opts.add_row("-t, --token TOKEN",      "Bearer token for auth scans")
            opts.add_row("--timeout SECS",         "Request timeout [dim](default: 10)[/]")
            opts.add_row("--delay SECS",           "Delay between requests [dim](default: 0.3)[/]")
            opts.add_row("-v, --verbose",          "Show evidence & remediation")
            opts.add_row("--help",                 "Show this help message")
            self.console.print(opts)
            self.console.print()

            # ── Modules table ─────────────────────────────────────────
            self._rule("MODULES")
            self.console.print()
            mtbl = Table(
                show_header=True,
                header_style="bold cyan",
                box=box.SIMPLE_HEAVY,
                pad_edge=False,
                show_edge=False,
            )
            mtbl.add_column("Module", style="green", min_width=14)
            mtbl.add_column("OWASP ID", style="yellow", min_width=12)
            mtbl.add_column("What it tests", style="white")
            for name, oid, desc in MODULE_INFO:
                mtbl.add_row(name, oid, desc)
            self.console.print(mtbl)
            self.console.print()

            # ── Examples ──────────────────────────────────────────────
            self._rule("EXAMPLES")
            self.console.print()
            examples = [
                ("Full scan",        "python main.py -u http://localhost:8000 --all"),
                ("With token",       "python main.py -u http://api.target.com -t eyJhbG... --all"),
                ("Specific modules", "python main.py -u http://localhost:8000 -m bola jwt rate_limit"),
                ("Swagger spec",     "python main.py -u http://localhost:8000 --swagger openapi.json --all"),
                ("Verbose output",   "python main.py -u http://localhost:8000 --all -v"),
                ("Custom headers",   'python main.py -u http://api.target.com -H "X-API-Key: abc" --all'),
            ]
            for label, cmd in examples:
                self.console.print(f"  [dim]# {label}[/]")
                self.console.print(f"  [bold white]{cmd}[/]")
                self.console.print()

            # ── Footer ────────────────────────────────────────────────
            self._rule()
            self.console.print(
                "  [dim]⚠️  Use only against systems you own or have written permission to test.[/]"
            )
            self.console.print()
        else:
            # Plain-text fallback
            print("USAGE:")
            print("  python main.py -u <TARGET_URL> [options]")
            print()
            print("OPTIONS:")
            print("  -u, --url URL           Target base URL (required)")
            print("  -m, --modules M [M..]   Specific modules to run")
            print("  --all                   Run all modules (default)")
            print("  --swagger FILE          OpenAPI/Swagger JSON spec")
            print("  -H Header:Value         Custom header (repeatable)")
            print("  -t, --token TOKEN       Bearer token for auth scans")
            print("  --timeout SECS          Request timeout (default: 10)")
            print("  --delay SECS            Delay between requests (default: 0.3)")
            print("  -v, --verbose           Show evidence & remediation")
            print("  --help                  Show this help message")
            print()
            print("MODULES:")
            for name, oid, desc in MODULE_INFO:
                print(f"  {name:<14} {oid:<12} {desc}")
            print()
            print("EXAMPLES:")
            print("  python main.py -u http://localhost:8000 --all")
            print("  python main.py -u http://localhost:8000 -m bola jwt")
            print()

    # ── Config ────────────────────────────────────────────────────────────

    def print_config(self, config: ScanConfig) -> None:
        self._rule("SCAN CONFIG")
        self._print()
        self._print(f"  [bold cyan]Target[/]   : {config.target_url}")
        mod_line = ", ".join(config.modules)
        if len(mod_line) > 65:
            mod_line = mod_line[:62] + "..."
        self._print(f"  [bold cyan]Modules[/]  : {mod_line}")
        self._print(f"  [bold cyan]Timeout[/]  : {config.timeout}s")
        self._print(f"  [bold cyan]Delay[/]    : {config.delay}s")
        if config.swagger_file:
            self._print(f"  [bold cyan]Swagger[/]  : {config.swagger_file}")
        if config.verbose:
            self._print(f"  [bold cyan]Verbose[/]  : ON")
        self._print()
        self._rule()
        self._print()

    # ── Module results ────────────────────────────────────────────────────

    def print_module_results(self, module: BaseModule, owasp_title: str) -> None:
        if not module.findings:
            if self.console:
                self._print(
                    f"  [dim]✓[/] [bold]{module.name}[/] "
                    f"[dim]({owasp_title})[/] — [green]clean[/]"
                )
            return

        header = f"[{module.owasp_id}] {owasp_title}"
        self._print(f"  [bold]┌─ {header}[/]")
        self._print(
            f"  [bold]└─[/] [yellow]⚠️[/]  [bold]{module.name}[/]: "
            f"{len(module.findings)} finding(s)",
        )
        for fn in module.findings:
            icon = SEV_ICON.get(fn.severity, "•")
            color = SEV_COLOR.get(fn.severity, "white")
            self._print(
                f"     {icon}  [{color}]{fn.severity.value}[/] {escape(fn.title)}",
            )
            self._print(f"        [dim]→[/] {fn.method} {fn.endpoint}")
            if self.verbose:
                if fn.description:
                    self._print(f"        [dim]{fn.description}[/]")
                if fn.evidence:
                    self._print(f"        [dim]Evidence:[/] {fn.evidence[:500]}")
                if fn.remediation:
                    self._print(f"        [dim]Fix:[/] {fn.remediation}")
        self._print()

    # ── Summary ───────────────────────────────────────────────────────────

    def print_summary(self, results: ScanResults) -> None:
        self._print()
        self._rule("SCAN SUMMARY")
        self._print()
        if results.target_url:
            self._print(f"  [bold]Target[/]   : {results.target_url}")
        self._print(f"  [bold]Duration[/] : {results.duration_seconds:.1f}s")
        self._print(f"  [bold]Modules[/]  : {len(results.modules_run)} run")
        self._print()

        total = len(results.findings)
        if total == 0:
            self._print("  [bold green]✅ No vulnerabilities found![/]")
        else:
            self._print(
                f"  {SEV_ICON[Severity.CRITICAL]}  [bold red]CRITICAL   "
                f"{results.critical_count}[/]",
            )
            self._print(
                f"  {SEV_ICON[Severity.HIGH]}  [red]HIGH       "
                f"{results.high_count}[/]",
            )
            self._print(
                f"  {SEV_ICON[Severity.MEDIUM]}  [yellow]MEDIUM     "
                f"{results.medium_count}[/]",
            )
            self._print(
                f"  {SEV_ICON[Severity.LOW]}  [blue]LOW        "
                f"{results.low_count}[/]",
            )
            self._print(
                f"  {SEV_ICON[Severity.INFO]}  [dim]INFO       "
                f"{results.info_count}[/]",
            )
            self._print()
            self._print(f"  [bold]Total[/]    : {total} finding(s)")

        self._print()
        self._rule()
        self._print()
