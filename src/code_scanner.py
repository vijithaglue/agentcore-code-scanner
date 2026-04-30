"""
Code Scanner — static analysis of LLM-generated code before execution.

Runs Bandit (Python security linter) and custom pattern checks on code
BEFORE it is sent to the Code Interpreter sandbox.

This is the recommended first layer of defense for code scanning.
"""

import json
import logging
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger("agentcore-scanner")


@dataclass
class ScanFinding:
    """A single finding from code scanning."""

    rule_id: str
    severity: str  # LOW, MEDIUM, HIGH
    confidence: str  # LOW, MEDIUM, HIGH
    description: str
    line_number: Optional[int] = None
    line_content: Optional[str] = None
    source: str = "bandit"  # "bandit" or "custom"

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "line_number": self.line_number,
            "line_content": self.line_content,
            "source": self.source,
        }


@dataclass
class ScanReport:
    """Complete scan report for a code snippet."""

    code: str
    findings: list[ScanFinding] = field(default_factory=list)
    passed: bool = True
    high_severity_count: int = 0
    medium_severity_count: int = 0
    low_severity_count: int = 0

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "findings_count": len(self.findings),
            "high_severity": self.high_severity_count,
            "medium_severity": self.medium_severity_count,
            "low_severity": self.low_severity_count,
            "findings": [f.to_dict() for f in self.findings],
        }


# Custom patterns to detect in LLM-generated code
CUSTOM_PATTERNS = [
    {
        "id": "CUSTOM-001",
        "pattern": r"subprocess\.(call|run|Popen)\s*\(",
        "description": "Subprocess execution detected — potential command injection risk",
        "severity": "MEDIUM",
    },
    {
        "id": "CUSTOM-002",
        "pattern": r"(os\.system|os\.popen)\s*\(",
        "description": "OS command execution detected",
        "severity": "HIGH",
    },
    {
        "id": "CUSTOM-003",
        "pattern": r"eval\s*\(|exec\s*\(",
        "description": "Dynamic code execution (eval/exec) detected",
        "severity": "HIGH",
    },
    {
        "id": "CUSTOM-004",
        "pattern": r"(requests\.get|urllib\.request|http\.client)\s*\(",
        "description": "Network request detected — verify sandbox network mode",
        "severity": "LOW",
    },
    {
        "id": "CUSTOM-005",
        "pattern": r"open\s*\(.*(\/etc\/|\/var\/|\/tmp\/|\.\.\/)",
        "description": "File access outside expected paths detected",
        "severity": "MEDIUM",
    },
    {
        "id": "CUSTOM-006",
        "pattern": r"(__import__|importlib\.import_module)\s*\(",
        "description": "Dynamic import detected",
        "severity": "MEDIUM",
    },
    {
        "id": "CUSTOM-007",
        "pattern": (
            r"(AKIA[0-9A-Z]{16}|password\s*=\s*['\"][^'\"]+['\"]"
            r"|secret\s*=\s*['\"][^'\"]+['\"])"
        ),
        "description": "Potential hardcoded credential detected",
        "severity": "HIGH",
    },
]


class CodeScanner:
    """Scans LLM-generated code for security issues."""

    def __init__(
        self,
        min_severity: str = "LOW",
        min_confidence: str = "MEDIUM",
        block_on_high: bool = False,
    ):
        self.min_severity = min_severity
        self.min_confidence = min_confidence
        self.block_on_high = block_on_high
        self._severity_order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}

    def scan(self, code: str, language: str = "python") -> ScanReport:
        """Run all scanners on the provided code.

        Args:
            code: The LLM-generated code to scan.
            language: Programming language (currently only Python supported).

        Returns:
            ScanReport with all findings.
        """
        report = ScanReport(code=code)

        if language == "python":
            # Run Bandit static analysis
            bandit_findings = self._run_bandit(code)
            report.findings.extend(bandit_findings)

        # Run custom pattern checks (language-agnostic)
        custom_findings = self._run_custom_patterns(code)
        report.findings.extend(custom_findings)

        # Calculate severity counts
        for finding in report.findings:
            if finding.severity == "HIGH":
                report.high_severity_count += 1
            elif finding.severity == "MEDIUM":
                report.medium_severity_count += 1
            else:
                report.low_severity_count += 1

        # Determine pass/fail
        if self.block_on_high and report.high_severity_count > 0:
            report.passed = False

        logger.info(
            f"Scan complete: {len(report.findings)} findings "
            f"(H:{report.high_severity_count} "
            f"M:{report.medium_severity_count} "
            f"L:{report.low_severity_count})"
        )
        return report

    def _run_bandit(self, code: str) -> list[ScanFinding]:
        """Run Bandit security linter on Python code."""
        findings = []

        try:
            # Write code to a temp file for Bandit
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".py", delete=False
            ) as f:
                f.write(code)
                temp_path = f.name

            # Find bandit executable — prefer the one in our venv
            bandit_cmd = shutil.which("bandit") or str(
                Path(sys.executable).parent / "bandit"
            )

            # Run Bandit with JSON output
            result = subprocess.run(
                [
                    bandit_cmd,
                    "-f", "json",
                    "-ll",  # LOW and above
                    temp_path,
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.stdout:
                bandit_output = json.loads(result.stdout)
                for issue in bandit_output.get("results", []):
                    sev = issue.get("issue_severity", "LOW").upper()
                    conf = issue.get("issue_confidence", "LOW").upper()

                    # Filter by configured thresholds
                    if (
                        self._severity_order.get(sev, 0)
                        >= self._severity_order.get(self.min_severity, 0)
                        and self._severity_order.get(conf, 0)
                        >= self._severity_order.get(self.min_confidence, 0)
                    ):
                        findings.append(
                            ScanFinding(
                                rule_id=issue.get("test_id", "unknown"),
                                severity=sev,
                                confidence=conf,
                                description=issue.get("issue_text", ""),
                                line_number=issue.get("line_number"),
                                line_content=issue.get(
                                    "line_range_content", ""
                                ),
                                source="bandit",
                            )
                        )

        except FileNotFoundError:
            logger.warning(
                "Bandit not installed. Install with: pip install bandit"
            )
        except subprocess.TimeoutExpired:
            logger.warning("Bandit scan timed out")
        except json.JSONDecodeError:
            logger.warning("Failed to parse Bandit output")
        except Exception as e:
            logger.error(f"Bandit scan error: {e}")
        finally:
            # Clean up temp file
            try:
                Path(temp_path).unlink(missing_ok=True)
            except Exception:
                pass

        return findings

    def _run_custom_patterns(self, code: str) -> list[ScanFinding]:
        """Run custom regex pattern checks on code."""
        findings = []
        lines = code.split("\n")

        for pattern_def in CUSTOM_PATTERNS:
            for i, line in enumerate(lines, 1):
                if re.search(pattern_def["pattern"], line):
                    findings.append(
                        ScanFinding(
                            rule_id=pattern_def["id"],
                            severity=pattern_def["severity"],
                            confidence="HIGH",
                            description=pattern_def["description"],
                            line_number=i,
                            line_content=line.strip(),
                            source="custom",
                        )
                    )

        return findings
