"""API4:2023 — lack of rate limiting / brute-force friendly auth."""

from __future__ import annotations

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule

_RATE_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-rate-limit-limit",
    "retry-after",
    "ratelimit-limit",
)


class RateLimitModule(BaseModule):
    name = "rate_limit"
    owasp_id = "API4:2023"
    description = "Unrestricted Resource Consumption / missing rate limits"

    def run(self) -> list[Finding]:
        paths = ["/api/auth/login", "/api/login"]
        for method, path in self.routes:
            if method == "POST" and "login" in path.lower():
                if path not in paths:
                    paths.append(path)
        for path in paths:
            if self._login_allows_unlimited_attempts(path):
                break
        return self.findings

    def _login_allows_unlimited_attempts(self, path: str) -> bool:
        codes: list[int] = []
        last_response = None
        for _ in range(28):
            try:
                last_response = self.session.request_fast(
                    "POST",
                    path,
                    json={"username": "__nope__", "password": "__bad__"},
                    headers={"Content-Type": "application/json"},
                )
            except Exception:
                return False
            codes.append(last_response.status_code)
            if last_response.status_code == 429:
                return False
        if not codes or last_response is None:
            return False
        if 429 in codes:
            return False
        has_limit_header = any(
            any(h.lower() in lk for lk in _RATE_HEADERS)
            for h in last_response.headers
        )
        if has_limit_header:
            return False
        failures = sum(1 for c in codes if c in (401, 403, 400, 422))
        if failures < len(codes) * 0.5:
            return False
        self.add_finding(
            Finding(
                module=self.name,
                owasp_id=self.owasp_id,
                title="No effective rate limiting on authentication endpoint",
                severity=Severity.MEDIUM,
                endpoint=path,
                method="POST",
                description=f"Sent {len(codes)} rapid failed logins; no 429 and no common rate-limit headers observed.",
                evidence=f"status_codes_sample={codes[:12]}",
                remediation="Add rate limits, CAPTCHA, and account lockout; return generic errors.",
            ),
        )
        return True
