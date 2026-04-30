"""
Code Extractor — captures generated code from Code Interpreter invocations.

This module answers the question:
  "How can we get the code generated and export it?"

The code is available at THREE points:
  1. BEFORE execution: from the arguments.code parameter you pass to invoke_code_interpreter
  2. DURING execution: from the EventStream (stdout/stderr as code runs)
  3. AFTER execution: from the final stream event with structuredContent

The raw generated code is always available BEFORE execution because your
application constructs the arguments dict. This is the primary extraction point.
"""

import json
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger("agentcore-scanner")


@dataclass
class ExtractedCode:
    """A code snippet extracted from a Code Interpreter invocation."""

    code: str
    language: str
    session_id: str
    timestamp: str
    execution_output: Optional[str] = None
    execution_error: Optional[str] = None
    exit_code: Optional[int] = None
    execution_time_ms: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "language": self.language,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "execution_output": self.execution_output,
            "execution_error": self.execution_error,
            "exit_code": self.exit_code,
            "execution_time_ms": self.execution_time_ms,
        }


class CodeExtractor:
    """Extracts and collects all code from Code Interpreter sessions."""

    def __init__(self):
        self.extracted: list[ExtractedCode] = []

    def extract_from_invocation(
        self,
        session_id: str,
        code: str,
        language: str,
        timestamp: str,
    ) -> ExtractedCode:
        """Extract code from an invocation (pre-execution).

        This is called BEFORE the code is sent to the Code Interpreter.
        The code string comes directly from the arguments dict that your
        application builds for invoke_code_interpreter.
        """
        extracted = ExtractedCode(
            code=code,
            language=language,
            session_id=session_id,
            timestamp=timestamp,
        )
        self.extracted.append(extracted)
        logger.info(
            f"Extracted code snippet: {len(code)} chars ({language})"
        )
        return extracted

    def update_with_results(
        self,
        extracted: ExtractedCode,
        output: str = None,
        error: str = None,
        exit_code: int = None,
        execution_time_ms: float = None,
    ):
        """Update an extracted code entry with execution results."""
        extracted.execution_output = output
        extracted.execution_error = error
        extracted.exit_code = exit_code
        extracted.execution_time_ms = execution_time_ms

    def get_all_code(self) -> list[dict]:
        """Return all extracted code snippets."""
        return [e.to_dict() for e in self.extracted]

    def get_code_for_export(self) -> list[dict]:
        """Return code formatted for S3/CloudWatch export."""
        return [
            {
                "session_id": e.session_id,
                "timestamp": e.timestamp,
                "language": e.language,
                "code": e.code,
                "output": e.execution_output,
                "error": e.execution_error,
                "exit_code": e.exit_code,
                "execution_time_ms": e.execution_time_ms,
            }
            for e in self.extracted
        ]

    @staticmethod
    def parse_stream_results(stream_events: list[dict]) -> dict:
        """Parse a list of stream events into consolidated results.

        The EventStream from invoke_code_interpreter yields events like:
        {
            "result": {
                "content": [{"type": "text", "text": "..."}],
                "structuredContent": {
                    "stdout": "...",
                    "stderr": "...",
                    "exitCode": 0,
                    "executionTime": 123.0
                },
                "isError": false
            }
        }
        """
        all_output = []
        all_errors = []
        exit_code = None
        execution_time = None
        is_error = False

        for event in stream_events:
            result = event.get("result", {})
            if not result:
                continue

            # Collect text output
            for content in result.get("content", []):
                if content.get("type") == "text":
                    text = content.get("text", "")
                    if text:
                        all_output.append(text)

            # Collect structured content
            structured = result.get("structuredContent", {})
            if structured:
                if structured.get("stdout"):
                    all_output.append(structured["stdout"])
                if structured.get("stderr"):
                    all_errors.append(structured["stderr"])
                if structured.get("exitCode") is not None:
                    exit_code = structured["exitCode"]
                if structured.get("executionTime") is not None:
                    execution_time = structured["executionTime"]

            if result.get("isError"):
                is_error = True

        return {
            "output": "\n".join(all_output),
            "errors": "\n".join(all_errors),
            "exit_code": exit_code,
            "execution_time_ms": execution_time,
            "is_error": is_error,
        }
