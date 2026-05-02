"""API2/API8 — JWT weaknesses (none alg, weak secret)."""

from __future__ import annotations

import jwt as pyjwt

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule

_WEAK_SECRETS = ("", "secret", "changeme", "password", "jwt_secret", "test", "admin")


class JwtModule(BaseModule):
    name = "jwt"
    owasp_id = "API2:2023"
    description = "Broken Authentication — JWT misuse"

    def run(self) -> list[Finding]:
        me_paths = {"/api/me"}
        for method, path in self.routes:
            if method == "GET" and path.rstrip("/").endswith("/me"):
                me_paths.add(path)
        for path in me_paths:
            if self._try_none_alg(path):
                return self.findings
            if self._try_weak_secrets(path):
                return self.findings
        return self.findings

    def _auth_header(self, token: str) -> dict[str, str]:
        return self.session.headers_with({"Authorization": f"Bearer {token}"})

    def _try_none_alg(self, path: str) -> bool:
        try:
            token = pyjwt.encode(
                {"user_id": 1, "role": "user"},
                "",
                algorithm="none",
            )
        except Exception:
            return False
        try:
            r = self.session.get(path, headers=self._auth_header(token))
        except Exception:
            return False
        if r.status_code == 200 and "username" in (r.text or "").lower():
            self.add_finding(
                Finding(
                    module=self.name,
                    owasp_id=self.owasp_id,
                    title='JWT accepted with "none" algorithm (signature bypass)',
                    severity=Severity.CRITICAL,
                    endpoint=path,
                    method="GET",
                    description="Server accepted an unsigned JWT or alg=none token.",
                    evidence=(r.text or "")[:400],
                    remediation='Reject "none" algorithm; enforce strict alg allow-list and signature verification.',
                ),
            )
            return True
        return False

    def _try_weak_secrets(self, path: str) -> bool:
        for secret in _WEAK_SECRETS:
            try:
                token = pyjwt.encode(
                    {"user_id": 1, "role": "user"},
                    secret,
                    algorithm="HS256",
                )
            except Exception:
                continue
            try:
                r = self.session.get(path, headers=self._auth_header(token))
            except Exception:
                continue
            if r.status_code == 200 and "username" in (r.text or "").lower():
                self.add_finding(
                    Finding(
                        module=self.name,
                        owasp_id=self.owasp_id,
                        title="JWT forged with weak / guessable HMAC secret",
                        severity=Severity.CRITICAL,
                        endpoint=path,
                        method="GET",
                        description="HS256 token signed with a trivial secret was accepted.",
                        evidence=f"secret_guess={secret!r} body_preview={(r.text or '')[:300]}",
                        remediation="Use strong random secrets, rotate keys, prefer asymmetric algorithms.",
                    ),
                )
                return True
        return False
