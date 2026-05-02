"""API2:2023 — broken authentication."""

from __future__ import annotations

import json

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule

_DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("test", "test"),
]

_LOGIN_PATHS = ("/api/login", "/api/auth/login")


class AuthModule(BaseModule):
    name = "auth"
    owasp_id = "API2:2023"
    description = "Broken Authentication"

    def run(self) -> list[Finding]:
        self._probe_unauthenticated_list()
        self._probe_default_credentials()
        return self.findings

    def _probe_unauthenticated_list(self) -> None:
        candidates = {"/api/users"}
        for method, path in self.routes:
            if method == "GET" and "user" in path.lower() and "/{" not in path:
                candidates.add(path)
        for path in sorted(candidates):
            try:
                r = self.session.get(path)
            except Exception:
                continue
            if r.status_code != 200:
                continue
            try:
                data = r.json()
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(data, list) and data and isinstance(data[0], dict):
                first = data[0]
                if "password" in first or "email" in first:
                    self.add_finding(
                        Finding(
                            module=self.name,
                            owasp_id=self.owasp_id,
                            title="Missing authentication on sensitive list endpoint",
                            severity=Severity.HIGH,
                            endpoint=path,
                            method="GET",
                            description="Unauthenticated request returned a collection that looks like user records.",
                            evidence=str(first)[:400],
                            remediation="Require strong authentication and authorization for user listings.",
                        ),
                    )
                    return

    def _probe_default_credentials(self) -> None:
        login_paths = set(_LOGIN_PATHS)
        for method, path in self.routes:
            if method == "POST" and "login" in path.lower():
                login_paths.add(path)
        for path in login_paths:
            for user, password in _DEFAULT_CREDS:
                try:
                    r = self.session.post(
                        path,
                        json={"username": user, "password": password},
                        headers={"Content-Type": "application/json"},
                    )
                except Exception:
                    continue
                if r.status_code == 200:
                    try:
                        body = r.json()
                    except (json.JSONDecodeError, ValueError):
                        body = {}
                    if "access_token" in body or "token" in body:
                        self.add_finding(
                            Finding(
                                module=self.name,
                                owasp_id=self.owasp_id,
                                title=f"Default or weak credentials accepted: {user}:{password}",
                                severity=Severity.CRITICAL,
                                endpoint=path,
                                method="POST",
                                description="Login succeeded with a commonly used username/password pair.",
                                evidence=str(body)[:300],
                                remediation="Enforce strong passwords, MFA, and lockout / rate limits.",
                            ),
                        )
                        return
