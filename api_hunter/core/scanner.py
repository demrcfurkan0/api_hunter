"""Orchestrates modules and aggregates results."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Type

from api_hunter.core.config import ScanConfig
from api_hunter.core.finding import Finding, ScanResults
from api_hunter.core.session import HttpSession
from api_hunter.core.swagger_parser import parse_swagger_file
from api_hunter.modules.auth_bypass import AuthModule
from api_hunter.modules.base import BaseModule
from api_hunter.modules.bola import BolaModule
from api_hunter.modules.info_leakage import InfoLeakModule
from api_hunter.modules.injection import InjectionModule
from api_hunter.modules.jwt_attacks import JwtModule
from api_hunter.modules.mass_assignment import MassAssignModule
from api_hunter.modules.rate_limit import RateLimitModule
from api_hunter.modules.ssrf import SsrfModule
from api_hunter.modules.bfla import BflaModule
from api_hunter.reporter.terminal import TerminalReporter

DEFAULT_ROUTES: list[tuple[str, str]] = [
    ("GET", "/api/users"),
    ("GET", "/api/users/{user_id}"),
    ("GET", "/api/orders/{order_id}"),
    ("POST", "/api/login"),
    ("POST", "/api/register"),
    ("POST", "/api/auth/login"),
    ("GET", "/api/me"),
    ("GET", "/api/search"),
    ("POST", "/api/fetch"),
    ("GET", "/api/debug"),
    ("GET", "/api/admin/users"),
    ("GET", "/api/admin/settings"),
]

MODULE_REGISTRY: dict[str, Type[BaseModule]] = {
    "bola": BolaModule,
    "auth": AuthModule,
    "mass_assign": MassAssignModule,
    "rate_limit": RateLimitModule,
    "jwt": JwtModule,
    "injection": InjectionModule,
    "ssrf": SsrfModule,
    "bfla": BflaModule,
    "info_leak": InfoLeakModule,
}

MODULE_OWASP_TITLE: dict[str, str] = {
    "bola": "Broken Object Level Authorization",
    "auth": "Broken Authentication",
    "mass_assign": "Unrestricted Access to Sensitive Business Flows",
    "rate_limit": "Lack of Resources & Rate Limiting",
    "jwt": "Broken Authentication — JWT",
    "injection": "Injection / Security Misconfiguration",
    "ssrf": "Server-Side Request Forgery",
    "bfla": "Broken Function Level Authorization",
    "info_leak": "Improper Inventory Management / Sensitive Exposure",
}


class Scanner:
    def __init__(self, config: ScanConfig, reporter: TerminalReporter) -> None:
        self.config = config
        self.reporter = reporter
        self.session = HttpSession(
            config.target_url,
            headers=config.headers,
            timeout=config.timeout,
            delay=config.delay,
        )

    def run(self) -> ScanResults:
        start = time.perf_counter()
        routes: list[tuple[str, str]] = list(DEFAULT_ROUTES)
        if self.config.swagger_file:
            path = Path(self.config.swagger_file)
            if path.is_file():
                try:
                    for item in parse_swagger_file(path):
                        if item not in routes:
                            routes.append(item)
                except (OSError, ValueError):
                    pass

        findings: list[Finding] = []
        modules_run: list[str] = []

        logger = logging.getLogger("api_hunter")
        for name in self.config.modules:
            cls = MODULE_REGISTRY.get(name)
            if cls is None:
                logger.warning("Unknown module '%s' — skipping. Available: %s",
                               name, ", ".join(MODULE_REGISTRY))
                continue
            mod = cls(self.session, self.config, routes)
            try:
                mod.run()
            except Exception:
                logger.exception("Module '%s' crashed", name)
            findings.extend(mod.findings)
            modules_run.append(name)
            title = MODULE_OWASP_TITLE.get(name, mod.description)
            self.reporter.print_module_results(mod, title)

        duration = time.perf_counter() - start
        return ScanResults(
            findings=findings,
            duration_seconds=duration,
            modules_run=modules_run,
            target_url=self.config.target_url,
        )
