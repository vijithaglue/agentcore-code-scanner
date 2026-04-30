"""
S3 Exporter — exports generated code, execution results, and scan reports to S3.

This module answers the question:
  "How can we get the code generated and export it to S3?"
"""

import json
import logging
from datetime import datetime, timezone

import boto3

logger = logging.getLogger("agentcore-scanner")


class S3Exporter:
    """Exports code artifacts to an S3 bucket."""

    def __init__(self, bucket: str, prefix: str = "agentcore-code-interpreter", region: str = "us-east-1"):
        self.bucket = bucket
        self.prefix = prefix
        self.s3 = boto3.client("s3", region_name=region)

    def export_code(self, session_id: str, code: str, language: str = "python") -> str:
        """Export a single code snippet to S3.

        Returns the S3 key where the code was stored.
        """
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        ext = {"python": "py", "javascript": "js", "typescript": "ts"}.get(language, "txt")
        key = f"{self.prefix}/{session_id}/{timestamp}/generated_code.{ext}"

        self.s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=code.encode("utf-8"),
            ContentType=f"text/x-{language}",
            Metadata={
                "session-id": session_id,
                "language": language,
                "generated-at": timestamp,
            },
        )
        logger.info(f"Exported code to s3://{self.bucket}/{key}")
        return key

    def export_execution_results(self, session_id: str, results: dict) -> str:
        """Export execution results to S3."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        key = f"{self.prefix}/{session_id}/{timestamp}/execution_results.json"

        self.s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=json.dumps(results, indent=2, default=str).encode("utf-8"),
            ContentType="application/json",
        )
        logger.info(f"Exported results to s3://{self.bucket}/{key}")
        return key

    def export_scan_report(self, session_id: str, report: dict) -> str:
        """Export scan report to S3."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        key = f"{self.prefix}/{session_id}/{timestamp}/scan_report.json"

        self.s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=json.dumps(report, indent=2, default=str).encode("utf-8"),
            ContentType="application/json",
        )
        logger.info(f"Exported scan report to s3://{self.bucket}/{key}")
        return key

    def export_full_session(
        self,
        session_id: str,
        code_snippets: list[dict],
        events: list[dict],
        scan_reports: list[dict],
    ) -> dict:
        """Export all artifacts from a complete session.

        Returns a dict of S3 keys for each exported artifact.
        """
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base = f"{self.prefix}/{session_id}/{timestamp}"
        keys = {}

        # Export all code snippets
        for i, snippet in enumerate(code_snippets):
            ext = {"python": "py", "javascript": "js", "typescript": "ts"}.get(
                snippet.get("language", "python"), "txt"
            )
            key = f"{base}/code_{i:03d}.{ext}"
            self.s3.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=snippet.get("code", "").encode("utf-8"),
            )
            keys[f"code_{i}"] = key

        # Export events log
        key = f"{base}/events.json"
        self.s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=json.dumps(events, indent=2, default=str).encode("utf-8"),
            ContentType="application/json",
        )
        keys["events"] = key

        # Export scan reports
        key = f"{base}/scan_reports.json"
        self.s3.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=json.dumps(scan_reports, indent=2, default=str).encode("utf-8"),
            ContentType="application/json",
        )
        keys["scan_reports"] = key

        logger.info(
            f"Exported full session to s3://{self.bucket}/{base}/ "
            f"({len(keys)} artifacts)"
        )
        return keys
