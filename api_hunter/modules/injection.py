"""API8:2023 — injection (SQL error reflection, basic XSS probe)."""

from __future__ import annotations

import re

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule

_SQL_ERR = re.compile(
    r"(sqlite|syntax error|sql error|operationalerror|mysql|postgresql|ora-\d|"
    r"unclosed quotation|you have an error in your sql)",
    re.I,
)

_XSS_MARK = "<svg onload=ahunter>"


class InjectionModule(BaseModule):
    name = "injection"
    owasp_id = "API8:2023"
    description = "Security Misconfiguration / injection flaws"

    def run(self) -> list[Finding]:
        search_paths: set[str] = set()
        for method, path in self.routes:
            if method == "GET" and "search" in path.lower():
                search_paths.add(path.split("?")[0])
        if not search_paths:
            search_paths.add("/api/search")
        payloads_sql = ["'", "\"", "' OR '1'='1' --", "1' AND '1'='2"]
        for base in search_paths:
            for p in payloads_sql:
                try:
                    r = self.session.get(base, params={"q": p})
                except Exception:
                    continue
                text = r.text or ""
                if _SQL_ERR.search(text) or (
                    r.status_code == 400 and "error" in text.lower() and "query" in text.lower()
                ):
                    self.add_finding(
                        Finding(
                            module=self.name,
                            owasp_id=self.owasp_id,
                            title="SQL error or query detail leaked (likely SQLi surface)",
                            severity=Severity.HIGH,
                            endpoint=base,
                            method="GET",
                            description="Response contained database/SQL error patterns after a metacharacter probe.",
                            evidence=text[:600],
                            remediation="Use parameterized queries; never concatenate user input into SQL.",
                        ),
                    )
                    return self.findings
            try:
                rx = self.session.get(base, params={"q": _XSS_MARK})
            except Exception:
                continue
            if _XSS_MARK in (rx.text or ""):
                self.add_finding(
                    Finding(
                        module=self.name,
                        owasp_id=self.owasp_id,
                        title="Reflected input in response (XSS candidate)",
                        severity=Severity.MEDIUM,
                        endpoint=base,
                        method="GET",
                        description="Probe string was reflected verbatim in the response body.",
                        evidence=(rx.text or "")[:400],
                        remediation="Encode output contextually; use Content-Security-Policy.",
                    ),
                )
                return self.findings
        return self.findings
