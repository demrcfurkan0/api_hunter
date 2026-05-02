"""HTTP session with shared headers, timeout, and polite delay."""

from __future__ import annotations

import time
from typing import Any

import requests


class HttpSession:
    def __init__(
        self,
        base_url: str,
        headers: dict[str, str] | None = None,
        timeout: int = 10,
        delay: float = 0.3,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.delay = delay
        self._session = requests.Session()
        if headers:
            self._session.headers.update(headers)

    def headers_with(self, extra: dict[str, str]) -> dict[str, str]:
        merged: dict[str, str] = {}
        for k, v in self._session.headers.items():
            merged[str(k)] = str(v)
        merged.update(extra)
        return merged

    def update_headers(self, headers: dict[str, str]) -> None:
        self._session.headers.update(headers)

    def _url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if not path.startswith("/"):
            path = "/" + path
        return f"{self.base_url}{path}"

    def request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        time.sleep(self.delay)
        kwargs.setdefault("timeout", self.timeout)
        return self._session.request(method, self._url(path), **kwargs)

    def request_fast(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        """Same as ``request`` but without the polite delay (e.g. rate-limit probes)."""
        kwargs.setdefault("timeout", self.timeout)
        return self._session.request(method, self._url(path), **kwargs)

    def get(self, path: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> requests.Response:
        return self.request("POST", path, **kwargs)

    def put(self, path: str, **kwargs: Any) -> requests.Response:
        return self.request("PUT", path, **kwargs)

    def delete(self, path: str, **kwargs: Any) -> requests.Response:
        return self.request("DELETE", path, **kwargs)

    def patch(self, path: str, **kwargs: Any) -> requests.Response:
        return self.request("PATCH", path, **kwargs)
