"""Unit tests for the code scanner module."""

import unittest

from src.code_scanner import CodeScanner


class TestCodeScanner(unittest.TestCase):
    """Tests for the CodeScanner custom pattern detection."""

    def setUp(self):
        self.scanner = CodeScanner(
            min_severity="LOW",
            min_confidence="LOW",
            block_on_high=True,
        )

    def test_safe_code_passes(self):
        code = """
def add(a, b):
    return a + b

result = add(1, 2)
print(result)
"""
        report = self.scanner.scan(code)
        # Custom patterns should find nothing in safe code
        custom_findings = [f for f in report.findings if f.source == "custom"]
        self.assertEqual(len(custom_findings), 0)

    def test_detects_eval(self):
        code = 'result = eval("2 + 2")'
        report = self.scanner.scan(code)
        custom = [f for f in report.findings if f.source == "custom"]
        self.assertTrue(any(f.rule_id == "CUSTOM-003" for f in custom))

    def test_detects_subprocess(self):
        code = 'import subprocess\nsubprocess.run(["ls"])'
        report = self.scanner.scan(code)
        custom = [f for f in report.findings if f.source == "custom"]
        self.assertTrue(any(f.rule_id == "CUSTOM-001" for f in custom))

    def test_detects_os_system(self):
        code = 'import os\nos.system("rm -rf /")'
        report = self.scanner.scan(code)
        custom = [f for f in report.findings if f.source == "custom"]
        self.assertTrue(any(f.rule_id == "CUSTOM-002" for f in custom))

    def test_detects_hardcoded_aws_key(self):
        code = 'api_key = "AKIAIOSFODNN7EXAMPLE"'
        report = self.scanner.scan(code)
        custom = [f for f in report.findings if f.source == "custom"]
        self.assertTrue(any(f.rule_id == "CUSTOM-007" for f in custom))

    def test_detects_network_request(self):
        code = 'import requests\nrequests.get("https://example.com")'
        report = self.scanner.scan(code)
        custom = [f for f in report.findings if f.source == "custom"]
        self.assertTrue(any(f.rule_id == "CUSTOM-004" for f in custom))

    def test_block_on_high_severity(self):
        code = 'import os\nos.system("whoami")'
        report = self.scanner.scan(code)
        self.assertFalse(report.passed)
        self.assertGreater(report.high_severity_count, 0)

    def test_severity_counts(self):
        code = """
import subprocess
import requests
import os

os.system("ls")
subprocess.run(["ls"])
requests.get("https://example.com")
"""
        report = self.scanner.scan(code)
        self.assertGreater(report.high_severity_count, 0)
        self.assertGreater(report.medium_severity_count, 0)
        self.assertGreater(report.low_severity_count, 0)


if __name__ == "__main__":
    unittest.main()
