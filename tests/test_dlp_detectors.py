"""Pluggable DLP detector interface (PoC).

Covers the orchestration that matters on the hot path: external findings merge
with the built-in regex, a fail-closed external detector blocks (raises), a
fail-open one degrades to nothing, a detector crash is treated as fail-open
(never silently blocks), and the response-mapping / fail-mode of the HTTP
detector itself."""
import unittest
from unittest.mock import patch

from app.dlp.detector import Finding, ScanResult
from app.dlp.detectors import (
    DlpUnavailableError,
    HttpDetector,
    RegexDetector,
    build_detectors,
    scan_all,
)


def _finding(cat="SECRETS", name="x"):
    return Finding(pattern_name=name, category=cat, severity="high", location="prompt")


class _Fake:
    def __init__(self, name, findings=None, raises=None):
        self.name = name
        self._findings = findings or []
        self._raises = raises

    async def scan(self, text, location, *, db):
        if self._raises is not None:
            raise self._raises
        result = ScanResult(location=location)
        result.findings.extend(self._findings)
        return result


class TestScanAllOrchestration(unittest.IsolatedAsyncioTestCase):
    async def test_external_findings_merge_with_builtin(self):
        fakes = [_Fake("regex", [_finding("PII", "regex-hit")]),
                 _Fake("http", [_finding("SECRETS", "ext-hit")])]
        with patch("app.dlp.detectors.build_detectors", return_value=fakes):
            result = await scan_all("some text", location="prompt", db=None, config={})
        self.assertEqual(result.categories, {"PII", "SECRETS"})
        self.assertEqual(len(result.findings), 2)

    async def test_fail_closed_external_raises(self):
        fakes = [_Fake("regex", [_finding()]),
                 _Fake("http", raises=DlpUnavailableError("collector down"))]
        with patch("app.dlp.detectors.build_detectors", return_value=fakes):
            with self.assertRaises(DlpUnavailableError):
                await scan_all("x", db=None, config={})

    async def test_fail_open_external_degrades_to_builtin(self):
        # A fail-open detector handles its own failure and contributes nothing.
        fakes = [_Fake("regex", [_finding("PII")]), _Fake("http", [])]
        with patch("app.dlp.detectors.build_detectors", return_value=fakes):
            result = await scan_all("x", db=None, config={})
        self.assertEqual(result.categories, {"PII"})

    async def test_unexpected_detector_crash_is_fail_open(self):
        # A generic crash (a bug) must not block all traffic — logged, skipped.
        fakes = [_Fake("regex", [_finding("PII")]),
                 _Fake("http", raises=RuntimeError("bug"))]
        with patch("app.dlp.detectors.build_detectors", return_value=fakes):
            result = await scan_all("x", db=None, config={})
        self.assertEqual(result.categories, {"PII"})


class TestHttpDetector(unittest.TestCase):
    def test_map_findings_skips_categoryless_and_defaults_severity(self):
        det = HttpDetector(url="https://dlp.example/scan")
        body = {"findings": [
            {"category": "SECRETS", "name": "aws_key", "severity": "high"},
            {"name": "no-category"},          # skipped
            {"category": "PII"},               # severity defaults
        ]}
        result = det._map_findings(body, "prompt")
        self.assertEqual([f.category for f in result.findings], ["SECRETS", "PII"])
        self.assertEqual(result.findings[1].severity, "high")

    def test_map_findings_empty_body(self):
        det = HttpDetector(url="https://dlp.example/scan")
        self.assertTrue(det._map_findings({}, "prompt").is_clean)

    def test_on_failure_fail_closed_raises(self):
        det = HttpDetector(url="x", fail_closed=True)
        with self.assertRaises(DlpUnavailableError):
            det._on_failure("prompt", RuntimeError("timeout"))

    def test_on_failure_fail_open_returns_empty(self):
        det = HttpDetector(url="x", fail_closed=False)
        self.assertTrue(det._on_failure("prompt", RuntimeError("timeout")).is_clean)


class TestBuildDetectors(unittest.TestCase):
    def test_regex_always_present_no_config(self):
        detectors = build_detectors({})
        self.assertEqual([d.name for d in detectors], ["regex"])
        self.assertIsInstance(detectors[0], RegexDetector)

    def test_http_added_and_configured(self):
        detectors = build_detectors({"dlp_detectors": [
            {"type": "http", "enabled": True, "url": "https://d/scan",
             "fail_mode": "open", "timeout": 1.5},
        ]})
        self.assertEqual([d.name for d in detectors], ["regex", "http"])
        http = detectors[1]
        self.assertFalse(http.fail_closed)      # fail_mode: open
        self.assertEqual(http.timeout, 1.5)

    def test_disabled_unknown_and_misconfigured_skipped(self):
        detectors = build_detectors({"dlp_detectors": [
            {"type": "http", "enabled": False, "url": "https://off"},
            {"type": "nope", "enabled": True},
            {"type": "http", "enabled": True},   # no url -> KeyError -> skipped
        ]})
        self.assertEqual([d.name for d in detectors], ["regex"])
