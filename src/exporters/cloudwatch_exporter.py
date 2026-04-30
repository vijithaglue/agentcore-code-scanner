"""
CloudWatch Exporter — exports generated code and events to CloudWatch Logs.

This module answers the question:
  "How can we export generated code to a CloudWatch Log Group?"
"""

import json
import logging
import time

import boto3

logger = logging.getLogger("agentcore-scanner")


class CloudWatchExporter:
    """Exports code artifacts to CloudWatch Logs."""

    def __init__(
        self,
        log_group: str = "/agentcore/code-interpreter/generated-code",
        region: str = "us-east-1",
        retention_days: int = 30,
    ):
        self.log_group = log_group
        self.logs = boto3.client("logs", region_name=region)
        self.retention_days = retention_days
        self._ensure_log_group()

    def _ensure_log_group(self):
        """Create the log group if it doesn't exist."""
        try:
            self.logs.create_log_group(logGroupName=self.log_group)
            self.logs.put_retention_policy(
                logGroupName=self.log_group,
                retentionInDays=self.retention_days,
            )
            logger.info(f"Created log group: {self.log_group}")
        except self.logs.exceptions.ResourceAlreadyExistsException:
            pass
        except Exception as e:
            logger.error(f"Failed to create log group: {e}")

    def _ensure_log_stream(self, stream_name: str):
        """Create a log stream if it doesn't exist."""
        try:
            self.logs.create_log_stream(
                logGroupName=self.log_group,
                logStreamName=stream_name,
            )
        except self.logs.exceptions.ResourceAlreadyExistsException:
            pass

    def _put_log_event(self, stream_name: str, message: dict):
        """Put a single log event to CloudWatch."""
        self._ensure_log_stream(stream_name)
        self.logs.put_log_events(
            logGroupName=self.log_group,
            logStreamName=stream_name,
            logEvents=[
                {
                    "timestamp": int(time.time() * 1000),
                    "message": json.dumps(message, default=str),
                }
            ],
        )

    def log_code_generated(self, session_id: str, code: str, language: str):
        """Log a code generation event (pre-execution)."""
        stream_name = f"session-{session_id}"
        self._put_log_event(
            stream_name,
            {
                "event_type": "code_generated",
                "session_id": session_id,
                "language": language,
                "code_length": len(code),
                "code": code,
            },
        )
        logger.info(f"Logged code_generated to CloudWatch: {stream_name}")

    def log_execution_result(
        self,
        session_id: str,
        code: str,
        output: str,
        exit_code: int = None,
        execution_time_ms: float = None,
        is_error: bool = False,
    ):
        """Log an execution result event (post-execution)."""
        stream_name = f"session-{session_id}"
        self._put_log_event(
            stream_name,
            {
                "event_type": "execution_result",
                "session_id": session_id,
                "code": code,
                "output": output,
                "exit_code": exit_code,
                "execution_time_ms": execution_time_ms,
                "is_error": is_error,
            },
        )
        logger.info(f"Logged execution_result to CloudWatch: {stream_name}")

    def log_scan_report(self, session_id: str, report: dict):
        """Log a scan report event."""
        stream_name = f"session-{session_id}"
        self._put_log_event(
            stream_name,
            {
                "event_type": "scan_report",
                "session_id": session_id,
                "scan_report": report,
            },
        )
        logger.info(f"Logged scan_report to CloudWatch: {stream_name}")

    def log_session_summary(self, session_id: str, summary: dict):
        """Log a session summary event."""
        stream_name = f"session-{session_id}"
        self._put_log_event(
            stream_name,
            {
                "event_type": "session_summary",
                "session_id": session_id,
                "summary": summary,
            },
        )
        logger.info(f"Logged session_summary to CloudWatch: {stream_name}")
