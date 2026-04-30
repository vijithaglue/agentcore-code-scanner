"""
Event Tracker — monitors Code Interpreter sessions in real-time.

This module answers the question:
  "How can we check while a Code Interpreter session is established
   that the agent is generating code?"

Approach:
  - Wraps the InvokeCodeInterpreter call to intercept the code BEFORE execution
  - Streams the EventStream response to capture results DURING execution
  - Records structured metadata AFTER execution completes
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("agentcore-scanner")


@dataclass
class CodeExecutionEvent:
    """Represents a single code execution event within a session."""

    session_id: str
    code: str
    language: str
    timestamp: str
    phase: str  # "pre_execution", "during_execution", "post_execution"
    output: Optional[str] = None
    stderr: Optional[str] = None
    exit_code: Optional[int] = None
    execution_time_ms: Optional[float] = None
    is_error: bool = False
    scan_findings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "code": self.code,
            "language": self.language,
            "timestamp": self.timestamp,
            "phase": self.phase,
            "output": self.output,
            "stderr": self.stderr,
            "exit_code": self.exit_code,
            "execution_time_ms": self.execution_time_ms,
            "is_error": self.is_error,
            "scan_findings": self.scan_findings,
        }


class EventTracker:
    """Tracks all code generation and execution events in a session."""

    def __init__(self):
        self.events: list[CodeExecutionEvent] = []
        self._callbacks = []

    def on_event(self, callback):
        """Register a callback to be called on each event.

        Callback signature: callback(event: CodeExecutionEvent)
        """
        self._callbacks.append(callback)

    def _notify(self, event: CodeExecutionEvent):
        """Notify all registered callbacks."""
        for cb in self._callbacks:
            try:
                cb(event)
            except Exception as e:
                logger.error(f"Event callback error: {e}")

    def track_pre_execution(
        self, session_id: str, code: str, language: str = "python"
    ) -> CodeExecutionEvent:
        """Track code BEFORE it is sent to the Code Interpreter.

        This is the key interception point — the code is available here
        before execution, making it ideal for scanning.
        """
        event = CodeExecutionEvent(
            session_id=session_id,
            code=code,
            language=language,
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase="pre_execution",
        )
        self.events.append(event)
        self._notify(event)
        logger.info(
            f"[PRE-EXEC] Session {session_id}: "
            f"Code intercepted ({len(code)} chars, {language})"
        )
        return event

    def track_stream_event(
        self, session_id: str, code: str, stream_event: dict
    ) -> Optional[CodeExecutionEvent]:
        """Track events DURING execution from the EventStream.

        The Code Interpreter returns a streaming response. Each event
        in the stream contains partial results as code executes.
        """
        result = stream_event.get("result", {})
        if not result:
            return None

        output_parts = []
        for content in result.get("content", []):
            if content.get("type") == "text":
                output_parts.append(content.get("text", ""))

        structured = result.get("structuredContent", {})

        event = CodeExecutionEvent(
            session_id=session_id,
            code=code,
            language="python",
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase="during_execution",
            output="\n".join(output_parts) if output_parts else None,
            stderr=structured.get("stderr"),
            exit_code=structured.get("exitCode"),
            execution_time_ms=structured.get("executionTime"),
            is_error=result.get("isError", False),
        )
        self.events.append(event)
        self._notify(event)

        if event.is_error:
            logger.warning(
                f"[DURING-EXEC] Session {session_id}: Error detected"
            )
        else:
            logger.debug(
                f"[DURING-EXEC] Session {session_id}: Stream event received"
            )

        return event

    def track_post_execution(
        self,
        session_id: str,
        code: str,
        all_output: str,
        exit_code: Optional[int],
        execution_time_ms: Optional[float],
        is_error: bool,
        scan_findings: list = None,
    ) -> CodeExecutionEvent:
        """Track the final state AFTER execution completes."""
        event = CodeExecutionEvent(
            session_id=session_id,
            code=code,
            language="python",
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase="post_execution",
            output=all_output,
            exit_code=exit_code,
            execution_time_ms=execution_time_ms,
            is_error=is_error,
            scan_findings=scan_findings or [],
        )
        self.events.append(event)
        self._notify(event)
        logger.info(
            f"[POST-EXEC] Session {session_id}: "
            f"Completed (exit={exit_code}, "
            f"time={execution_time_ms}ms, error={is_error})"
        )
        return event

    def get_all_events(self) -> list[dict]:
        """Return all tracked events as dicts."""
        return [e.to_dict() for e in self.events]

    def get_all_generated_code(self) -> list[dict]:
        """Return all generated code snippets with metadata.

        Filters to pre_execution events which contain the raw code
        before it was sent to the interpreter.
        """
        return [
            {"code": e.code, "language": e.language, "timestamp": e.timestamp}
            for e in self.events
            if e.phase == "pre_execution"
        ]

    def summary(self) -> dict:
        """Return a summary of all tracked events."""
        total = len([e for e in self.events if e.phase == "pre_execution"])
        errors = len([e for e in self.events if e.is_error])
        findings = sum(
            len(e.scan_findings)
            for e in self.events
            if e.phase == "post_execution"
        )
        return {
            "total_executions": total,
            "errors": errors,
            "total_scan_findings": findings,
            "events_count": len(self.events),
        }
