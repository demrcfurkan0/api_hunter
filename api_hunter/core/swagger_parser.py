"""OpenAPI / Swagger 2.0 JSON path discovery."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


HTTP_OPS = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})


def load_spec(path: str | Path) -> dict[str, Any]:
    raw = Path(path).read_text(encoding="utf-8")
    return json.loads(raw)


def extract_routes(spec: dict[str, Any]) -> list[tuple[str, str]]:
    """Return list of (METHOD, path) e.g. ('GET', '/api/users')."""
    paths = spec.get("paths") or {}
    out: list[tuple[str, str]] = []
    for path_item, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            m = method.lower()
            if m not in HTTP_OPS:
                continue
            if not isinstance(op, dict):
                continue
            out.append((m.upper(), path_item))
    return out


def parse_swagger_file(path: str | Path) -> list[tuple[str, str]]:
    spec = load_spec(path)
    return extract_routes(spec)
