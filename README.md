# AgentCore Code Interpreter — Code Scanning & Observability Test Project

This project demonstrates how to:

1. **Track code generation events** during a Code Interpreter session (event tracking)
2. **Extract and export generated code** to S3 and CloudWatch Logs
3. **Capture code during and after session execution** (real-time streaming + post-session)
4. **Scan LLM-generated code** for security issues before/after execution

## Architecture

```
User Prompt
    │
    ▼
┌──────────────────────┐
│  Agent (Strands SDK)  │
│  + Code Interpreter   │
└──────┬───────────────┘
       │  invoke("executeCode", ...)
       ▼
┌──────────────────────┐     ┌─────────────────────┐
│  Event Tracker /      │────▶│  CloudWatch Logs     │
│  Code Interceptor     │     │  (real-time logging) │
└──────┬───────────────┘     └─────────────────────┘
       │
       ▼
┌──────────────────────┐     ┌─────────────────────┐
│  Code Scanner (Bandit │────▶│  S3 Bucket           │
│  + custom rules)      │     │  (code + scan report)│
└──────────────────────┘     └─────────────────────┘
```

## Recommendations: Code Scanning for LLM-Generated Code

See [RECOMMENDATIONS.md](./RECOMMENDATIONS.md) for the full analysis.

## Prerequisites

- Python 3.10+
- AWS credentials configured (`aws sts get-caller-identity`)
- IAM permissions for AgentCore Code Interpreter, S3, CloudWatch Logs, and Bedrock
- Access to Claude Sonnet model in your region

## Setup

```bash
cd agentcore-code-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configuration

Copy and edit the config:

```bash
cp config.example.yaml config.yaml
# Edit config.yaml with your AWS account details
```

## Usage

### 1. Run the full demo (event tracking + code export + scanning)

```bash
python main.py --prompt "Calculate the fibonacci sequence up to 100 and plot it"
```

### 2. Run with S3 export enabled

```bash
python main.py --prompt "Analyze a sample dataset" --export-s3 --s3-bucket my-bucket
```

### 3. Run with CloudWatch logging

```bash
python main.py --prompt "Generate a sorting algorithm" --export-cloudwatch
```

### 4. Run with code scanning

```bash
python main.py --prompt "Read a file and process data" --scan
```

### 5. Run all features together

```bash
python main.py \
  --prompt "Build a data pipeline that reads CSV, cleans data, and generates stats" \
  --export-s3 --s3-bucket my-code-artifacts-bucket \
  --export-cloudwatch \
  --scan
```

## Project Structure

```
agentcore-code-scanner/
├── README.md                    # This file
├── RECOMMENDATIONS.md           # Code scanning recommendations
├── requirements.txt             # Python dependencies
├── config.example.yaml          # Example configuration
├── main.py                      # Entry point
├── src/
│   ├── __init__.py
│   ├── agent_runner.py          # AgentCore Code Interpreter session manager
│   ├── event_tracker.py         # Real-time event tracking during sessions
│   ├── code_extractor.py        # Extract generated code from stream events
│   ├── code_scanner.py          # Security scanning (Bandit + custom rules)
│   ├── exporters/
│   │   ├── __init__.py
│   │   ├── s3_exporter.py       # Export code + reports to S3
│   │   └── cloudwatch_exporter.py  # Export to CloudWatch Logs
│   └── utils.py                 # Shared utilities
└── tests/
    └── test_code_scanner.py     # Unit tests for scanner
```
