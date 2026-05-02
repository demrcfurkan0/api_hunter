"""Abstract base for vulnerability modules."""

from __future__ import annotations

from abc import ABC, abstractmethod

from api_hunter.core.config import ScanConfig
from api_hunter.core.finding import Finding
from api_hunter.core.session import HttpSession


class BaseModule(ABC):
    name: str = ""
    owasp_id: str = ""
    description: str = ""

    def __init__(
        self,
        session: HttpSession,
        config: ScanConfig,
        routes: list[tuple[str, str]] | None = None,
    ) -> None:
        self.session = session
        self.config = config
        self.routes = routes or []
        self.findings: list[Finding] = []

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    @abstractmethod
    def run(self) -> list[Finding]:
        """Execute checks and populate ``self.findings``."""
