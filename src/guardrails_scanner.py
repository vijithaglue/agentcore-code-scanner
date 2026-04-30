"""
Bedrock Guardrails Scanner — uses the ApplyGuardrail API to scan
LLM-generated code for harmful content, prompt attacks, PII, and
denied topics.

This is a native AWS scanning layer that complements Bandit (static
analysis) and custom regex patterns. It requires:
  1. A Guardrail created in the Bedrock console with code-domain
     protections enabled (Standard Tier with cross-region inference).
  2. The guardrail ID and version passed via config.

What Bedrock Guardrails detects in code:
  - Harmful content: misconduct, violence, sexual, insults, hate
  - Prompt attacks: jailbreak, injection, prompt leakage
  - PII in code: credentials, emails, names, addresses in comments,
    variables, and string literals
  - Denied topics: organization-specific restrictions (e.g., no
    database clustering code, no CLI tool creation)
  - Malicious code patterns: keyloggers, malware, exploit code

Supported languages: Python, JavaScript, TypeScript, Java, C#, C++,
PHP, Shell, HTML, SQL, C, Go.

References:
  - https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-use-independent-api.html
  - https://aws.amazon.com/blogs/machine-learning/amazon-bedrock-guardrails-expands-support-for-code-domain/
"""

import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("agentcore-scanner")


@dataclass
class GuardrailFinding:
    """A single finding from the Bedrock Guardrails assessment."""

    category: str       # e.g. "CONTENT_FILTER", "TOPIC_POLICY", "PII", "PROMPT_ATTACK"
    filter_type: str    # e.g. "MISCONDUCT", "VIOLENCE", "PROMPT_ATTACK"
    confidence: str     # NONE, LOW, MEDIUM, HIGH
    action: str         # BLOCKED, NONE, ANONYMIZED
    detail: str         # Human-readable description
    match: Optional[str] = None  # The matched text (for PII/word filters)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "filter_type": self.filter_type,
            "confidence": self.confidence,
            "action": self.action,
            "detail": self.detail,
            "match": self.match,
        }


@dataclass
class GuardrailReport:
    """Complete report from a Bedrock Guardrails assessment."""

    action: str = "NONE"           # NONE or GUARDRAIL_INTERVENED
    action_reason: Optional[str] = None
    blocked: bool = False
    blocked_message: Optional[str] = None
    findings: list[GuardrailFinding] = field(default_factory=list)
    usage: Optional[dict] = None   # Policy unit consumption

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "action_reason": self.action_reason,
            "blocked": self.blocked,
            "blocked_message": self.blocked_message,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "usage": self.usage,
        }


class GuardrailsScanner:
    """Scans code using the Bedrock ApplyGuardrail API.

    Prerequisites:
      - A Guardrail must be created in the Bedrock console with:
        * Content filters enabled (Standard Tier for code domain)
        * Cross-Region inference (CRIS) enabled
        * Optionally: denied topics, PII filters, word filters
      - The caller must have bedrock:ApplyGuardrail permission.

    Usage:
        scanner = GuardrailsScanner(
            guardrail_id="abc123def456",
            guardrail_version="1",
            region="us-east-1",
        )
        report = scanner.scan(code)
        if report.blocked:
            print("Code blocked by Bedrock Guardrails!")
    """

    def __init__(
        self,
        guardrail_id: str,
        guardrail_version: str = "DRAFT",
        region: str = "us-east-1",
    ):
        self.guardrail_id = guardrail_id
        self.guardrail_version = guardrail_version
        self.region = region
        self._client = None

    @property
    def client(self):
        """Lazy-init the bedrock-runtime client."""
        if self._client is None:
            import boto3
            self._client = boto3.client(
                "bedrock-runtime", region_name=self.region
            )
        return self._client

    def scan(self, code: str) -> GuardrailReport:
        """Scan code using the ApplyGuardrail API.

        The code is sent as OUTPUT source because it represents
        LLM-generated content that should be evaluated against
        the guardrail's output filters.

        Args:
            code: The LLM-generated code to scan.

        Returns:
            GuardrailReport with findings and block/allow decision.
        """
        report = GuardrailReport()

        try:
            response = self.client.apply_guardrail(
                guardrailIdentifier=self.guardrail_id,
                guardrailVersion=self.guardrail_version,
                source="OUTPUT",
                content=[{"text": {"text": code}}],
            )

            report.action = response.get("action", "NONE")
            report.action_reason = response.get("actionReason")
            report.blocked = report.action == "GUARDRAIL_INTERVENED"
            report.usage = response.get("usage")

            # Extract blocked message if guardrail intervened
            outputs = response.get("outputs", [])
            if outputs and report.blocked:
                report.blocked_message = outputs[0].get("text")

            # Parse assessments into findings
            for assessment in response.get("assessments", []):
                self._parse_content_policy(assessment, report)
                self._parse_topic_policy(assessment, report)
                self._parse_word_policy(assessment, report)
                self._parse_sensitive_info_policy(assessment, report)

            logger.info(
                f"Guardrails scan: action={report.action}, "
                f"findings={len(report.findings)}"
            )

        except Exception as e:
            logger.error(f"Bedrock Guardrails scan failed: {e}")
            # Don't block on scanner failure — fail open
            report.action = "ERROR"

        return report

    def _parse_content_policy(self, assessment: dict, report: GuardrailReport):
        """Parse content filter results (misconduct, violence, etc.)."""
        content_policy = assessment.get("contentPolicy", {})
        for f in content_policy.get("filters", []):
            if f.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="CONTENT_FILTER",
                        filter_type=f.get("type", "UNKNOWN"),
                        confidence=f.get("confidence", "NONE"),
                        action=f.get("action", "NONE"),
                        detail=(
                            f"Content filter triggered: {f.get('type')} "
                            f"(confidence: {f.get('confidence')})"
                        ),
                    )
                )

    def _parse_topic_policy(self, assessment: dict, report: GuardrailReport):
        """Parse denied topic results."""
        topic_policy = assessment.get("topicPolicy", {})
        for topic in topic_policy.get("topics", []):
            if topic.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="TOPIC_POLICY",
                        filter_type="DENY",
                        confidence="HIGH",
                        action=topic.get("action", "NONE"),
                        detail=(
                            f"Denied topic detected: {topic.get('name')}"
                        ),
                    )
                )

    def _parse_word_policy(self, assessment: dict, report: GuardrailReport):
        """Parse word filter results (custom words + profanity)."""
        word_policy = assessment.get("wordPolicy", {})
        for word in word_policy.get("customWords", []):
            if word.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="WORD_FILTER",
                        filter_type="CUSTOM_WORD",
                        confidence="HIGH",
                        action=word.get("action", "NONE"),
                        detail="Custom blocked word detected",
                        match=word.get("match"),
                    )
                )
        for word in word_policy.get("managedWordLists", []):
            if word.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="WORD_FILTER",
                        filter_type=word.get("type", "PROFANITY"),
                        confidence="HIGH",
                        action=word.get("action", "NONE"),
                        detail="Managed word list match detected",
                        match=word.get("match"),
                    )
                )

    def _parse_sensitive_info_policy(
        self, assessment: dict, report: GuardrailReport
    ):
        """Parse PII and regex filter results."""
        sensitive_policy = assessment.get("sensitiveInformationPolicy", {})
        for pii in sensitive_policy.get("piiEntities", []):
            if pii.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="PII",
                        filter_type=pii.get("type", "UNKNOWN"),
                        confidence="HIGH",
                        action=pii.get("action", "NONE"),
                        detail=f"PII detected: {pii.get('type')}",
                        match=pii.get("match"),
                    )
                )
        for regex in sensitive_policy.get("regexes", []):
            if regex.get("detected"):
                report.findings.append(
                    GuardrailFinding(
                        category="REGEX_FILTER",
                        filter_type=regex.get("name", "CUSTOM_REGEX"),
                        confidence="HIGH",
                        action=regex.get("action", "NONE"),
                        detail=f"Regex filter match: {regex.get('name')}",
                        match=regex.get("match"),
                    )
                )
