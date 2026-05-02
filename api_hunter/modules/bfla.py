"""API3:2023 — Broken Function Level Authorization."""

from __future__ import annotations

import json

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule


class BflaModule(BaseModule):
    name = "bfla"
    owasp_id = "API3:2023"
    description = "Broken Function Level Authorization"

    def run(self) -> list[Finding]:
        candidates = [
            "/api/admin/users",
            "/api/admin/settings",
            "/admin/users",
        ]
        seen: set[str] = set()
        for method, path in self.routes:
            if method == "GET" and "/admin/" in path:
                candidates.append(path.split("?")[0])
        for path in candidates:
            p = path.split("?")[0]
            if p in seen:
                continue
            seen.add(p)
            try:
                r = self.session.get(p)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            try:
                data = r.json()
            except (json.JSONDecodeError, ValueError):
                data = None
            body = r.text or ""
            adminish = (
                isinstance(data, list)
                or (isinstance(data, dict) and ("secret" in data or "debug" in data))
                or "admin" in body.lower()
            )
            if adminish:
                self.add_finding(
                    Finding(
                        module=self.name,
                        owasp_id=self.owasp_id,
                        title="Admin or privileged function reachable without proper role checks",
                        severity=Severity.HIGH,
                        endpoint=p,
                        method="GET",
                        description="High-privilege style endpoint returned 200 to the scanner's request context.",
                        evidence=body[:500],
                        remediation="Enforce function-level authorization on all admin routes.",
                    ),
                )
                break
        return self.findings
