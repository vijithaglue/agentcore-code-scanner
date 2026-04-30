"""
Agent Runner — orchestrates Code Interpreter sessions with event tracking,
code extraction, scanning, and export.

This is the central module that ties everything together. It demonstrates:
  1. Event tracking DURING a session (real-time)
  2. Code extraction BEFORE and AFTER execution
  3. Code scanning BEFORE execution
  4. Export to S3 and CloudWatch at any point
"""

import json
import logging
from datetime import datetime, timezone
from typing import Optional

import boto3

from .code_extractor import CodeExtractor
from .code_scanner import CodeScanner
from .event_tracker import EventTracker
from .exporters.cloudwatch_exporter import CloudWatchExporter
from .exporters.s3_exporter import S3Exporter

logger = logging.getLogger("agentcore-scanner")


class AgentRunner:
    """Runs Code Interpreter sessions with full observability."""

    def __init__(self, config: dict):
        self.config = config
        self.region = config.get("aws", {}).get("region", "us-east-1")

        # Core components
        self.tracker = EventTracker()
        self.extractor = CodeExtractor()
        self.scanner = CodeScanner(
            min_severity=config.get("scanning", {}).get("min_severity", "LOW"),
            min_confidence=config.get("scanning", {}).get("min_confidence", "MEDIUM"),
            block_on_high=config.get("scanning", {}).get("block_on_high", False),
            guardrail_id=config.get("scanning", {}).get("guardrail_id"),
            guardrail_version=config.get("scanning", {}).get("guardrail_version", "DRAFT"),
            region=self.region,
        )

        # Exporters (initialized lazily)
        self._s3_exporter: Optional[S3Exporter] = None
        self._cw_exporter: Optional[CloudWatchExporter] = None

        # boto3 client for direct API usage
        self._client = boto3.client("bedrock-agentcore", region_name=self.region)

        # Session state
        self._code_interpreter_id: Optional[str] = None
        self._session_id: Optional[str] = None
        self._scan_reports: list[dict] = []

    @property
    def s3_exporter(self) -> Optional[S3Exporter]:
        if self._s3_exporter is None:
            s3_config = self.config.get("export", {}).get("s3", {})
            if s3_config.get("enabled"):
                self._s3_exporter = S3Exporter(
                    bucket=s3_config["bucket"],
                    prefix=s3_config.get("prefix", "agentcore-code-interpreter"),
                    region=self.region,
                )
        return self._s3_exporter

    @property
    def cw_exporter(self) -> Optional[CloudWatchExporter]:
        if self._cw_exporter is None:
            cw_config = self.config.get("export", {}).get("cloudwatch", {})
            if cw_config.get("enabled"):
                self._cw_exporter = CloudWatchExporter(
                    log_group=cw_config.get(
                        "log_group",
                        "/agentcore/code-interpreter/generated-code",
                    ),
                    region=self.region,
                    retention_days=cw_config.get("retention_days", 30),
                )
        return self._cw_exporter

    def create_code_interpreter(self) -> str:
        """Create a Code Interpreter resource (or use system default)."""
        ci_config = self.config.get("code_interpreter", {})
        identifier = ci_config.get("identifier", "system")

        if identifier != "system":
            self._code_interpreter_id = identifier
            logger.info(f"Using existing Code Interpreter: {identifier}")
            return identifier

        # Create a new Code Interpreter
        response = self._client.create_code_interpreter(
            name=f"scanner-ci-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
            networkMode=ci_config.get("network_mode", "SANDBOX").upper(),
        )
        self._code_interpreter_id = response["codeInterpreterIdentifier"]
        logger.info(f"Created Code Interpreter: {self._code_interpreter_id}")
        return self._code_interpreter_id

    def start_session(self) -> str:
        """Start a Code Interpreter session."""
        if not self._code_interpreter_id:
            self.create_code_interpreter()

        ci_config = self.config.get("code_interpreter", {})
        timeout = ci_config.get("session_timeout_minutes", 15)

        response = self._client.start_code_interpreter_session(
            codeInterpreterIdentifier=self._code_interpreter_id,
            sessionTimeoutInSeconds=timeout * 60,
        )
        self._session_id = response["sessionId"]
        logger.info(
            f"Started session: {self._session_id} "
            f"(timeout: {timeout}min)"
        )
        return self._session_id

    def execute_code(
        self,
        code: str,
        language: str = "python",
        scan_before: bool = True,
        export_realtime: bool = True,
    ) -> dict:
        """Execute code with full tracking, scanning, and export.

        This method demonstrates the complete lifecycle:
        1. BEFORE: Intercept code, scan it, log pre-execution event
        2. DURING: Stream events, track in real-time
        3. AFTER: Consolidate results, export to S3/CloudWatch

        Args:
            code: The code to execute.
            language: Programming language.
            scan_before: Whether to scan code before execution.
            export_realtime: Whether to export events in real-time.

        Returns:
            Dict with execution results, scan report, and export keys.
        """
        if not self._session_id:
            self.start_session()

        timestamp = datetime.now(timezone.utc).isoformat()
        result = {
            "session_id": self._session_id,
            "code": code,
            "language": language,
            "timestamp": timestamp,
        }

        # ── PHASE 1: PRE-EXECUTION ──────────────────────────────────
        # Track the code generation event
        self.tracker.track_pre_execution(self._session_id, code, language)

        # Extract the code (this is where you "get" the generated code)
        extracted = self.extractor.extract_from_invocation(
            session_id=self._session_id,
            code=code,
            language=language,
            timestamp=timestamp,
        )

        # Scan the code BEFORE execution
        scan_report = None
        if scan_before:
            scan_report = self.scanner.scan(code, language)
            self._scan_reports.append(scan_report.to_dict())
            result["scan_report"] = scan_report.to_dict()

            if not scan_report.passed:
                logger.warning(
                    f"Code BLOCKED by scanner: "
                    f"{scan_report.high_severity_count} HIGH severity findings"
                )
                result["blocked"] = True
                result["output"] = "Execution blocked by code scanner"
                return result

            if scan_report.findings:
                logger.info(
                    f"Scan findings (non-blocking): "
                    f"{len(scan_report.findings)} issues"
                )

        # Export pre-execution to CloudWatch (real-time)
        if export_realtime and self.cw_exporter:
            self.cw_exporter.log_code_generated(
                self._session_id, code, language
            )

        # ── PHASE 2: DURING EXECUTION ───────────────────────────────
        # Invoke the Code Interpreter and stream results
        logger.info(f"Executing code in session {self._session_id}...")

        response = self._client.invoke_code_interpreter(
            codeInterpreterIdentifier=self._code_interpreter_id,
            sessionId=self._session_id,
            name="executeCode",
            arguments={
                "code": code,
                "language": language,
                "clearContext": False,
            },
        )

        # Collect stream events (this is the DURING phase)
        stream_events = []
        for event in response.get("stream", []):
            stream_events.append(event)

            # Track each stream event in real-time
            self.tracker.track_stream_event(
                self._session_id, code, event
            )

        # ── PHASE 3: POST-EXECUTION ─────────────────────────────────
        # Parse consolidated results
        parsed = self.extractor.parse_stream_results(stream_events)

        # Update the extracted code with execution results
        self.extractor.update_with_results(
            extracted,
            output=parsed["output"],
            error=parsed["errors"],
            exit_code=parsed["exit_code"],
            execution_time_ms=parsed["execution_time_ms"],
        )

        # Track post-execution event
        self.tracker.track_post_execution(
            session_id=self._session_id,
            code=code,
            all_output=parsed["output"],
            exit_code=parsed["exit_code"],
            execution_time_ms=parsed["execution_time_ms"],
            is_error=parsed["is_error"],
            scan_findings=(
                [f.to_dict() for f in scan_report.findings]
                if scan_report
                else []
            ),
        )

        # Export post-execution to CloudWatch
        if export_realtime and self.cw_exporter:
            self.cw_exporter.log_execution_result(
                session_id=self._session_id,
                code=code,
                output=parsed["output"],
                exit_code=parsed["exit_code"],
                execution_time_ms=parsed["execution_time_ms"],
                is_error=parsed["is_error"],
            )
            if scan_report:
                self.cw_exporter.log_scan_report(
                    self._session_id, scan_report.to_dict()
                )

        result.update(parsed)
        result["blocked"] = False
        return result

    def export_session_to_s3(self) -> Optional[dict]:
        """Export all session artifacts to S3 (post-session).

        Call this after the session is complete to archive everything.
        """
        if not self.s3_exporter or not self._session_id:
            return None

        keys = self.s3_exporter.export_full_session(
            session_id=self._session_id,
            code_snippets=self.extractor.get_all_code(),
            events=self.tracker.get_all_events(),
            scan_reports=self._scan_reports,
        )
        logger.info(f"Session exported to S3: {len(keys)} artifacts")
        return keys

    def stop_session(self):
        """Stop the current session and clean up."""
        if self._session_id and self._code_interpreter_id:
            try:
                self._client.stop_code_interpreter_session(
                    codeInterpreterIdentifier=self._code_interpreter_id,
                    sessionId=self._session_id,
                )
                logger.info(f"Stopped session: {self._session_id}")
            except Exception as e:
                logger.error(f"Failed to stop session: {e}")

    def cleanup(self):
        """Stop session and optionally delete the Code Interpreter."""
        self.stop_session()

        ci_config = self.config.get("code_interpreter", {})
        if (
            self._code_interpreter_id
            and ci_config.get("identifier") == "system"
        ):
            # Only delete if we created it
            try:
                self._client.delete_code_interpreter(
                    codeInterpreterIdentifier=self._code_interpreter_id
                )
                logger.info(
                    f"Deleted Code Interpreter: {self._code_interpreter_id}"
                )
            except Exception as e:
                logger.error(f"Failed to delete Code Interpreter: {e}")

    def get_summary(self) -> dict:
        """Get a summary of the session."""
        return {
            "session_id": self._session_id,
            "code_interpreter_id": self._code_interpreter_id,
            "tracker_summary": self.tracker.summary(),
            "extracted_code_count": len(self.extractor.extracted),
            "scan_reports_count": len(self._scan_reports),
        }
