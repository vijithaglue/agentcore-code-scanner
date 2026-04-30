#!/usr/bin/env python3
"""
AgentCore Code Interpreter — Code Scanning & Observability Demo

Demonstrates:
  1. Event tracking during Code Interpreter sessions
  2. Code extraction and export to S3 / CloudWatch
  3. Pre-execution code scanning with Bandit + custom rules
  4. Real-time streaming of execution events

Usage:
  python main.py --prompt "Calculate fibonacci up to 100"
  python main.py --prompt "Sort a list" --scan --export-s3 --s3-bucket my-bucket
  python main.py --prompt "Analyze data" --export-cloudwatch
  python main.py --demo  # Run with sample code snippets (no LLM needed)
"""

import argparse
import json
import logging
import sys
from pathlib import Path

# Only import modules that don't require boto3 at the top level.
# AgentRunner (which depends on boto3) is imported lazily in run_live_mode()
# so that --demo works even when boto3 is broken or missing.
from src.code_scanner import CodeScanner
from src.event_tracker import EventTracker
from src.code_extractor import CodeExtractor
from src.utils import load_config, setup_logging


# Sample code snippets for demo mode (no LLM / Code Interpreter needed)
DEMO_CODE_SNIPPETS = [
    {
        "description": "Safe: Fibonacci calculation",
        "code": """
def fibonacci(n):
    \"\"\"Generate Fibonacci sequence up to n.\"\"\"
    fib = [0, 1]
    while fib[-1] < n:
        fib.append(fib[-1] + fib[-2])
    return [x for x in fib if x <= n]

result = fibonacci(100)
print(f"Fibonacci up to 100: {result}")
print(f"Count: {len(result)}")
""".strip(),
    },
    {
        "description": "Risky: Uses eval() and subprocess",
        "code": """
import subprocess
import os

user_input = "2 + 2"
result = eval(user_input)
print(f"Result: {result}")

output = subprocess.run(["ls", "-la"], capture_output=True, text=True)
print(output.stdout)
""".strip(),
    },
    {
        "description": "Risky: Hardcoded credentials and network access",
        "code": """
import requests

password = "SuperSecret123"
api_key = "AKIAIOSFODNN7EXAMPLE"

response = requests.get("https://api.example.com/data")
print(response.json())
""".strip(),
    },
    {
        "description": "Moderate: File operations with path traversal",
        "code": """
import json

# Read config from a relative path
with open("../../../etc/passwd") as f:
    content = f.read()

data = json.loads(content)
print(data)
""".strip(),
    },
]


def run_demo_mode():
    """Run in demo mode — scans sample code without a live session.

    This demonstrates the scanning and event tracking capabilities
    without requiring AWS credentials or a live Code Interpreter.
    """
    print("=" * 70)
    print("  AgentCore Code Scanner — DEMO MODE")
    print("  (No live Code Interpreter session required)")
    print("=" * 70)

    scanner = CodeScanner(
        min_severity="LOW",
        min_confidence="LOW",
        block_on_high=True,
    )
    tracker = EventTracker()
    extractor = CodeExtractor()

    # Register a real-time event callback
    def on_event(event):
        print(f"  📡 Event: [{event.phase}] {event.session_id}")

    tracker.on_event(on_event)

    for i, snippet in enumerate(DEMO_CODE_SNIPPETS):
        print(f"\n{'─' * 70}")
        print(f"  Snippet {i + 1}: {snippet['description']}")
        print(f"{'─' * 70}")
        print(f"\n  Code:\n")
        for line in snippet["code"].split("\n"):
            print(f"    {line}")

        # 1. Track pre-execution event
        tracker.track_pre_execution(
            session_id=f"demo-session-{i}",
            code=snippet["code"],
            language="python",
        )

        # 2. Extract the code
        extractor.extract_from_invocation(
            session_id=f"demo-session-{i}",
            code=snippet["code"],
            language="python",
            timestamp="2026-04-29T00:00:00Z",
        )

        # 3. Scan the code
        report = scanner.scan(snippet["code"])

        print(f"\n  Scan Results:")
        print(f"    Passed: {'✅ Yes' if report.passed else '❌ No (BLOCKED)'}")
        print(f"    Findings: {len(report.findings)}")
        print(
            f"    Severity: H={report.high_severity_count} "
            f"M={report.medium_severity_count} "
            f"L={report.low_severity_count}"
        )

        if report.findings:
            print(f"\n  Findings Detail:")
            for f in report.findings:
                icon = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🔵"}.get(
                    f.severity, "⚪"
                )
                print(
                    f"    {icon} [{f.severity}] {f.rule_id}: "
                    f"{f.description}"
                )
                if f.line_content:
                    print(f"       Line {f.line_number}: {f.line_content}")

    # Print summary
    print(f"\n{'=' * 70}")
    print("  SESSION SUMMARY")
    print(f"{'=' * 70}")
    summary = tracker.summary()
    print(f"  Total executions: {summary['total_executions']}")
    print(f"  Total events: {summary['events_count']}")
    print(f"\n  All extracted code snippets:")
    for code_info in extractor.get_all_code():
        print(
            f"    - Session: {code_info['session_id']}, "
            f"{len(code_info['code'])} chars"
        )
    print()


def run_live_mode(config: dict, code_to_run: str):
    """Run with a live Code Interpreter session.

    This demonstrates the full lifecycle:
    1. Create Code Interpreter + start session
    2. Intercept code before execution (scan it)
    3. Stream execution events in real-time
    4. Export everything to S3 / CloudWatch
    5. Clean up
    """
    print("=" * 70)
    print("  AgentCore Code Scanner — LIVE MODE")
    print("=" * 70)

    # Import AgentRunner here so boto3 is only loaded for live mode
    from src.agent_runner import AgentRunner

    runner = AgentRunner(config)

    # Register real-time event callback for console output
    def on_event(event):
        phase_icon = {
            "pre_execution": "📝",
            "during_execution": "⚡",
            "post_execution": "✅",
        }.get(event.phase, "📡")
        print(f"  {phase_icon} [{event.phase}] Session: {event.session_id}")
        if event.output:
            print(f"     Output: {event.output[:200]}")
        if event.is_error:
            print(f"     ⚠️  Error detected!")

    runner.tracker.on_event(on_event)

    try:
        # Create Code Interpreter and start session
        print("\n  Setting up Code Interpreter...")
        runner.create_code_interpreter()
        runner.start_session()
        print(f"  Session ID: {runner._session_id}")

        # Execute code with scanning and tracking
        print(f"\n  Executing code ({len(code_to_run)} chars)...")
        result = runner.execute_code(
            code=code_to_run,
            language="python",
            scan_before=config.get("scanning", {}).get("enabled", True),
            export_realtime=True,
        )

        # Print results
        print(f"\n{'─' * 70}")
        print("  EXECUTION RESULTS")
        print(f"{'─' * 70}")
        print(f"  Blocked: {result.get('blocked', False)}")
        print(f"  Exit code: {result.get('exit_code')}")
        print(f"  Execution time: {result.get('execution_time_ms')}ms")
        print(f"  Error: {result.get('is_error', False)}")

        if result.get("output"):
            print(f"\n  Output:")
            for line in result["output"].split("\n")[:20]:
                print(f"    {line}")

        if result.get("scan_report"):
            report = result["scan_report"]
            print(f"\n  Scan Report:")
            print(f"    Passed: {report['passed']}")
            print(f"    Findings: {report['findings_count']}")
            for f in report.get("findings", []):
                print(f"    - [{f['severity']}] {f['description']}")

        # Export to S3 (post-session)
        s3_keys = runner.export_session_to_s3()
        if s3_keys:
            print(f"\n  S3 Export:")
            for name, key in s3_keys.items():
                print(f"    {name}: {key}")

        # Export summary to CloudWatch
        if runner.cw_exporter:
            runner.cw_exporter.log_session_summary(
                runner._session_id, runner.get_summary()
            )

        # Print session summary
        print(f"\n{'─' * 70}")
        print("  SESSION SUMMARY")
        print(f"{'─' * 70}")
        summary = runner.get_summary()
        print(json.dumps(summary, indent=2, default=str))

    finally:
        print("\n  Cleaning up...")
        runner.cleanup()
        print("  Done.")


def main():
    parser = argparse.ArgumentParser(
        description="AgentCore Code Interpreter — Code Scanning & Observability"
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run in demo mode (no live session, scans sample code)",
    )
    parser.add_argument(
        "--prompt",
        type=str,
        help="Code to execute in the Code Interpreter",
    )
    parser.add_argument(
        "--config",
        type=str,
        default="config.yaml",
        help="Path to config file (default: config.yaml)",
    )
    parser.add_argument(
        "--scan",
        action="store_true",
        help="Enable code scanning",
    )
    parser.add_argument(
        "--export-s3",
        action="store_true",
        help="Enable S3 export",
    )
    parser.add_argument(
        "--s3-bucket",
        type=str,
        help="S3 bucket name for export",
    )
    parser.add_argument(
        "--export-cloudwatch",
        action="store_true",
        help="Enable CloudWatch Logs export",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level",
    )

    args = parser.parse_args()
    setup_logging(args.log_level)

    if args.demo:
        run_demo_mode()
        return

    if not args.prompt:
        print("Error: --prompt is required in live mode. Use --demo for demo mode.")
        sys.exit(1)

    # Load config
    try:
        config = load_config(args.config)
    except FileNotFoundError:
        # Build config from CLI args
        config = {
            "aws": {"region": "us-east-1"},
            "code_interpreter": {
                "identifier": "system",
                "session_timeout_minutes": 15,
            },
            "export": {
                "s3": {
                    "enabled": args.export_s3,
                    "bucket": args.s3_bucket or "",
                    "prefix": "agentcore-code-interpreter",
                },
                "cloudwatch": {
                    "enabled": args.export_cloudwatch,
                    "log_group": "/agentcore/code-interpreter/generated-code",
                    "retention_days": 30,
                },
            },
            "scanning": {"enabled": args.scan, "min_severity": "LOW"},
        }

    # Override config with CLI args
    if args.export_s3:
        config.setdefault("export", {}).setdefault("s3", {})["enabled"] = True
    if args.s3_bucket:
        config.setdefault("export", {}).setdefault("s3", {})["bucket"] = args.s3_bucket
    if args.export_cloudwatch:
        config.setdefault("export", {}).setdefault("cloudwatch", {})["enabled"] = True
    if args.scan:
        config.setdefault("scanning", {})["enabled"] = True

    run_live_mode(config, args.prompt)


if __name__ == "__main__":
    main()
