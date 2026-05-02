"""Tests for core config, finding, session, and swagger_parser modules."""

import json
import os
import tempfile

from api_hunter.core.config import ScanConfig
from api_hunter.core.finding import Finding, ScanResults, Severity
from api_hunter.core.session import HttpSession
from api_hunter.core.swagger_parser import extract_routes, parse_swagger_file


# ── ScanConfig ────────────────────────────────────────────────────────────────

class TestScanConfig:
    def test_default_values(self):
        cfg = ScanConfig(target_url="http://test.com", modules=["bola"])
        assert cfg.timeout == 10
        assert cfg.delay == 0.3
        assert cfg.verbose is False
        assert cfg.headers == {}
        assert cfg.swagger_file is None

    def test_as_dict_contains_all_fields(self):
        cfg = ScanConfig(
            target_url="http://test.com",
            modules=["bola"],
            headers={"Authorization": "Bearer xxx"},
        )
        d = cfg.as_dict()
        assert "target_url" in d
        assert "modules" in d
        assert "headers" in d
        assert d["headers"]["Authorization"] == "Bearer xxx"

    def test_as_dict_values(self):
        cfg = ScanConfig(
            target_url="http://x.com",
            modules=["jwt", "bola"],
            timeout=30,
            delay=1.0,
            verbose=True,
        )
        d = cfg.as_dict()
        assert d["timeout"] == 30
        assert d["delay"] == 1.0
        assert d["verbose"] is True
        assert d["modules"] == ["jwt", "bola"]


# ── Finding ───────────────────────────────────────────────────────────────────

class TestFinding:
    def test_to_dict(self):
        f = Finding(
            module="test",
            owasp_id="API1:2023",
            title="Test Finding",
            severity=Severity.HIGH,
            endpoint="/api/x",
            method="GET",
            description="desc",
            evidence="ev",
            remediation="fix",
        )
        d = f.to_dict()
        assert d["severity"] == "HIGH"
        assert d["module"] == "test"
        assert d["endpoint"] == "/api/x"

    def test_default_optional_fields(self):
        f = Finding(
            module="m", owasp_id="X", title="T",
            severity=Severity.LOW, endpoint="/", method="GET",
            description="d",
        )
        assert f.evidence == ""
        assert f.remediation == ""


# ── ScanResults ───────────────────────────────────────────────────────────────

class TestScanResults:
    def _make_finding(self, sev: Severity) -> Finding:
        return Finding(
            module="x", owasp_id="X", title="T",
            severity=sev, endpoint="/", method="GET", description="",
        )

    def test_counts(self):
        findings = [
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.HIGH),
            self._make_finding(Severity.HIGH),
            self._make_finding(Severity.MEDIUM),
        ]
        sr = ScanResults(findings=findings)
        assert sr.critical_count == 1
        assert sr.high_count == 2
        assert sr.medium_count == 1
        assert sr.low_count == 0
        assert sr.info_count == 0

    def test_empty(self):
        sr = ScanResults()
        assert sr.critical_count == 0
        assert sr.duration_seconds == 0.0
        assert sr.modules_run == []
        assert sr.findings == []


# ── HttpSession ───────────────────────────────────────────────────────────────

class TestHttpSession:
    def test_url_construction(self):
        s = HttpSession("http://localhost:8000")
        assert s._url("/api/users") == "http://localhost:8000/api/users"

    def test_url_no_double_slash(self):
        s = HttpSession("http://localhost:8000/")
        assert s._url("/api/users") == "http://localhost:8000/api/users"

    def test_url_adds_leading_slash(self):
        s = HttpSession("http://localhost:8000")
        assert s._url("api/users") == "http://localhost:8000/api/users"

    def test_absolute_url_passthrough(self):
        s = HttpSession("http://localhost:8000")
        assert s._url("https://evil.com") == "https://evil.com"
        assert s._url("http://other.com") == "http://other.com"

    def test_headers_with_merge(self):
        s = HttpSession("http://localhost:8000", headers={"X-Base": "1"})
        merged = s.headers_with({"X-Extra": "2"})
        assert "X-Extra" in merged

    def test_base_url_trailing_slash_stripped(self):
        s = HttpSession("http://localhost:8000/")
        assert s.base_url == "http://localhost:8000"


# ── Swagger Parser ────────────────────────────────────────────────────────────

class TestSwaggerParser:
    def test_extract_routes_basic(self):
        spec = {
            "paths": {
                "/api/pets": {
                    "get": {"summary": "List"},
                    "post": {"summary": "Create"},
                }
            }
        }
        routes = extract_routes(spec)
        assert ("GET", "/api/pets") in routes
        assert ("POST", "/api/pets") in routes

    def test_extract_routes_ignores_non_http(self):
        spec = {"paths": {"/x": {"parameters": [], "get": {"summary": "ok"}}}}
        routes = extract_routes(spec)
        assert len(routes) == 1
        assert ("GET", "/x") in routes

    def test_empty_spec(self):
        assert extract_routes({}) == []
        assert extract_routes({"paths": None}) == []

    def test_parse_swagger_file_valid(self):
        spec = {"paths": {"/a": {"get": {}}}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(spec, f)
            name = f.name
        try:
            routes = parse_swagger_file(name)
            assert ("GET", "/a") in routes
        finally:
            os.unlink(name)

    def test_parse_swagger_file_invalid_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            f.write("not json")
            name = f.name
        try:
            parse_swagger_file(name)
            assert False, "Should have raised"
        except (json.JSONDecodeError, ValueError):
            pass
        finally:
            os.unlink(name)
