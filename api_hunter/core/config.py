"""Scan configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ScanConfig:
    target_url: str
    modules: list[str]
    headers: dict[str, str] = field(default_factory=dict)
    swagger_file: str | None = None
    timeout: int = 10
    delay: float = 0.3
    verbose: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "modules": self.modules,
            "headers": self.headers,
            "swagger_file": self.swagger_file,
            "timeout": self.timeout,
            "delay": self.delay,
            "verbose": self.verbose,
        }
