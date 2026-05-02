"""Tests for scanner module registry and reporter."""

from api_hunter.core.finding import Severity, ScanResults
from api_hunter.core.scanner import MODULE_REGISTRY, MODULE_OWASP_TITLE
from api_hunter.reporter.terminal import TerminalReporter, SEV_ICON
from api_hunter.modules.base import BaseModule
from api_hunter.core.config import ScanConfig
from api_hunter.core.session import HttpSession
from api_hunter.core.finding import Finding


# ── Module Registry ───────────────────────────────────────────────────────────

class TestModuleRegistry:
    EXPECTED_MODULES = {
        "bola", "auth", "mass_assign", "rate_limit",
        "jwt", "injection", "ssrf", "bfla", "info_leak",
    }

    def test_all_modules_registered(self):
        assert set(MODULE_REGISTRY.keys()) == self.EXPECTED_MODULES

    def test_all_modules_have_owasp_title(self):
        for name in MODULE_REGISTRY:
            assert name in MODULE_OWASP_TITLE, f"{name} has no OWASP title"

    def test_all_modules_are_base_module_subclass(self):
        for name, cls in MODULE_REGISTRY.items():
            assert issubclass(cls, BaseModule), f"{name} is not a BaseModule subclass"

    def test_all_modules_have_name_attribute(self):
        for name, cls in MODULE_REGISTRY.items():
            assert cls.name == name, f"Module {name} has cls.name={cls.name}"


# ── Base Module ───────────────────────────────────────────────────────────────

class TestBaseModule:
    def test_add_finding(self):
        class Dummy(BaseModule):
            name = "dummy"
            owasp_id = "TEST"
            description = "Test"
            def run(self):
                return self.findings

        cfg = ScanConfig(target_url="http://x", modules=[])
        s = HttpSession("http://x")
        m = Dummy(s, cfg)
        f = Finding(
            module="dummy", owasp_id="T", title="T",
            severity=Severity.LOW, endpoint="/", method="GET", description="",
        )
        m.add_finding(f)
        assert len(m.findings) == 1
        assert m.findings[0] is f

    def test_default_routes_empty(self):
        class Dummy(BaseModule):
            name = "d"
            def run(self): return self.findings

        cfg = ScanConfig(target_url="http://x", modules=[])
        s = HttpSession("http://x")
        m = Dummy(s, cfg)
        assert m.routes == []


# ── Terminal Reporter ─────────────────────────────────────────────────────────

class TestTerminalReporter:
    def test_all_severities_have_icons(self):
        from api_hunter.reporter.terminal import SEV_COLOR
        for sev in Severity:
            assert sev in SEV_ICON, f"Missing icon for {sev}"
            assert sev in SEV_COLOR, f"Missing color for {sev}"

    def test_banner_no_crash(self):
        r = TerminalReporter(verbose=False)
        r.banner()

    def test_print_help_no_crash(self):
        r = TerminalReporter(verbose=False)
        r.print_help()

    def test_print_config_no_crash(self):
        r = TerminalReporter(verbose=False)
        cfg = ScanConfig(target_url="http://test.com", modules=["bola", "jwt"])
        r.print_config(cfg)

    def test_print_summary_empty_results(self):
        r = TerminalReporter(verbose=False)
        sr = ScanResults()
        r.print_summary(sr)

    def test_print_summary_with_findings(self):
        r = TerminalReporter(verbose=False)
        findings = [
            Finding(module="x", owasp_id="X", title="T",
                    severity=Severity.CRITICAL, endpoint="/", method="GET",
                    description=""),
        ]
        sr = ScanResults(findings=findings, target_url="http://x", modules_run=["x"])
        r.print_summary(sr)

    def test_verbose_mode(self):
        r = TerminalReporter(verbose=True)
        assert r.verbose is True
