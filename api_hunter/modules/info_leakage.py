"""API3/API9 — sensitive exposure, debug endpoints, stack traces."""

from __future__ import annotations

import re

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule

_DEBUG_PATHS = (
    "/api/debug",
    "/api/admin/settings",
    "/debug",
    "/.env",
    "/actuator/env",
)

_SENSITIVE_PATTERNS = re.compile(
    r"(jwt_secret|secret|password|api_key|private_key|stack.?trace|traceback|"
    r"exception|sql.?error|sqlite|internal server)",
    re.I,
)


class InfoLeakModule(BaseModule):
    name = "info_leak"
    owasp_id = "API9:2023"
    description = "Improper Inventory Management / sensitive data exposure"

    def run(self) -> list[Finding]:
        checked: set[str] = set()
        for method, path in self.routes:
            if method == "GET" and any(
                p in path for p in ("/debug", "/admin", "settings", "actuator")
            ):
                self._check_get(path)
                checked.add(path)
        for path in _DEBUG_PATHS:
            if path not in checked:
                self._check_get(path)
        return self.findings

    def _check_get(self, path: str) -> None:
        try:
            r = self.session.get(path)
        except Exception as exc:  # noqa: BLE001
            self.add_finding(
                Finding(
                    module=self.name,
                    owasp_id=self.owasp_id,
                    title=f"Error reaching {path}",
                    severity=Severity.LOW,
                    endpoint=path,
                    method="GET",
                    description="Request failed while probing for information disclosure.",
                    evidence=str(exc),
                    remediation="Verify connectivity; treat as inconclusive.",
                ),
            )
            return
        if r.status_code != 200:
            return
        body = r.text or ""
        if not body:
            return
        if _SENSITIVE_PATTERNS.search(body):
            self.add_finding(
                Finding(
                    module=self.name,
                    owasp_id=self.owasp_id,
                    title="Sensitive or debug data exposed in response",
                    severity=Severity.HIGH,
                    endpoint=path,
                    method="GET",
                    description="Endpoint returned content matching debug or secret patterns.",
                    evidence=body[:800],
                    remediation="Disable debug routes in production; avoid returning secrets or stack traces.",
                ),
            )
