"""API1:2023 — BOLA / IDOR."""

from __future__ import annotations

import json

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule


class BolaModule(BaseModule):
    name = "bola"
    owasp_id = "API1:2023"
    description = "Broken Object Level Authorization"

    def run(self) -> list[Finding]:
        self._tried_prefix: set[str] = set()
        self._probe_pattern("/api/users/", [1, 2, 3], "user")
        self._probe_pattern("/api/orders/", [1, 2, 3], "order")
        for method, path in self.routes:
            if method != "GET" or "{" not in path:
                continue
            if "/users/" in path or "/orders/" in path:
                base = path.split("{", 1)[0].rstrip("/")
                if "/users" in base:
                    self._probe_pattern(base + "/", [1, 2], "user")
                elif "/orders" in base:
                    self._probe_pattern(base + "/", [1, 2], "order")
        return self.findings

    def _probe_pattern(self, prefix: str, ids: list[int], kind: str) -> None:
        if prefix in self._tried_prefix:
            return
        self._tried_prefix.add(prefix)
        results: list[tuple[int, int, str]] = []
        for i in ids:
            path = f"{prefix}{i}"
            try:
                r = self.session.get(path)
            except Exception:
                continue
            results.append((i, r.status_code, r.text[:500]))
        ok = [x for x in results if x[1] == 200]
        if len(ok) < 2:
            return
        bodies = [x[2] for x in ok]
        if not bodies[0] or not bodies[1]:
            return
        try:
            j0 = json.loads(bodies[0])
            j1 = json.loads(bodies[1])
        except (json.JSONDecodeError, ValueError):
            return
        if isinstance(j0, dict) and isinstance(j1, dict) and j0 != j1:
            sensitive = "password" in j0 or "password" in j1
            self.add_finding(
                Finding(
                    module=self.name,
                    owasp_id=self.owasp_id,
                    title=f"BOLA/IDOR: {kind} objects readable without ownership check",
                    severity=Severity.CRITICAL if sensitive else Severity.HIGH,
                    endpoint=prefix + "{id}",
                    method="GET",
                    description="Multiple object IDs returned 200 with different bodies without evident scope checks.",
                    evidence=f"id={ok[0][0]} keys={list(j0.keys())[:12]}; id={ok[1][0]} keys={list(j1.keys())[:12]}",
                    remediation="Enforce object-level authorization on every access; use non-guessable IDs.",
                ),
            )
