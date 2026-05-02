"""API5:2023 — Server-Side Request Forgery."""

from __future__ import annotations

from urllib.parse import urljoin

from api_hunter.core.finding import Finding, Severity
from api_hunter.modules.base import BaseModule


class SsrfModule(BaseModule):
    name = "ssrf"
    owasp_id = "API5:2023"
    description = "Server-Side Request Forgery"

    def run(self) -> list[Finding]:
        fetch_paths = {"/api/fetch"}
        for method, path in self.routes:
            if method == "POST" and "fetch" in path.lower():
                fetch_paths.add(path)
        internal = urljoin(self.config.target_url + "/", "api/debug")
        for path in fetch_paths:
            try:
                r = self.session.post(
                    path,
                    json={"url": internal},
                    headers={"Content-Type": "application/json"},
                )
            except Exception:
                continue
            text = r.text or ""
            if r.status_code == 200 and (
                "jwt_secret" in text.lower() or "python_version" in text.lower()
            ):
                self.add_finding(
                    Finding(
                        module=self.name,
                        owasp_id=self.owasp_id,
                        title="SSRF: server fetched internal URL and returned body",
                        severity=Severity.CRITICAL,
                        endpoint=path,
                        method="POST",
                        description="User-supplied URL was retrieved server-side; internal JSON leaked in response.",
                        evidence=text[:700],
                        remediation="Block private IPs/metadata URLs; use allow-lists or disable URL fetch.",
                    ),
                )
                break
        return self.findings
