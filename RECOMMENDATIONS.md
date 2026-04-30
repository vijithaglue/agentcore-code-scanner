# Code Scanning Recommendations for LLM-Generated Code via AgentCore Code Interpreter

## Executive Summary

Amazon Bedrock AgentCore Code Interpreter executes LLM-generated code in **isolated sandbox
environments**, which provides a strong baseline security posture. However, organizations should
implement additional code scanning layers to detect vulnerabilities, enforce coding standards,
and maintain audit trails for compliance.

## 1. How the Code Interpreter Handles Security Today

AgentCore Code Interpreter provides several built-in security mechanisms:

- **Sandbox isolation**: Each session runs in a containerized environment, isolated from other
  workloads and the broader AWS infrastructure.
- **Configurable network modes**: Choose between fully isolated (Sandbox) or controlled public
  network access.
- **Resource constraints**: Maximum limits on memory and CPU per session prevent resource abuse.
- **Session-scoped file storage**: Files are temporary and cleaned up automatically.
- **CloudTrail integration**: Audit trails for API calls (CreateCodeInterpreter,
  InvokeCodeInterpreter, etc.).
- **IAM-based access controls**: Fine-grained permissions for who can create/invoke sessions.

## 2. Recommended Code Scanning Approach

### Layer 1: Pre-Execution Static Analysis (Before Code Runs)

Intercept the generated code **before** it is sent to `InvokeCodeInterpreter` and run static
analysis:

| Tool | Purpose | Language Support |
|------|---------|-----------------|
| **Amazon Bedrock Guardrails (ApplyGuardrail API)** | Native AWS content filtering — detects harmful intent, PII, prompt attacks, and denied topics in code | Python, JS, TS, Java, C#, C++, PHP, Shell, HTML, SQL, C, Go |
| **Bandit** | Python security linter (injection, hardcoded secrets, unsafe functions) | Python |
| **Semgrep** | Pattern-based SAST with custom rules | Python, JS, TS |
| **Amazon CodeGuru Reviewer** | ML-powered code review | Python, Java |

**Recommendation**: Use Bedrock Guardrails as the first scanning layer for broad content safety
(harmful intent, PII, prompt attacks). Use Bandit for Python-specific structural vulnerabilities.
Use Semgrep for custom organizational rules. For enterprise deployments, add CodeGuru Reviewer.

### Layer 2: Runtime Monitoring (During Execution)

The Code Interpreter streams execution results in real-time. Monitor the stream for:

- **Error patterns**: `isError: true` in the response stream
- **Suspicious output**: Network calls, file system access outside expected paths
- **Resource consumption**: Track `executionTime` in `structuredContent`
- **stderr output**: Capture warnings and errors from `structuredContent.stderr`

### Layer 3: Post-Execution Audit (After Code Runs)

After execution completes:

- Archive the generated code + execution results to S3 for audit
- Send structured logs to CloudWatch for monitoring dashboards
- Run deeper analysis tools (CodeGuru, SonarQube) on the archived code
- Compare code patterns against known vulnerability databases

## 3. Event Tracking During Sessions

### How to detect when the agent is generating code

The AgentCore Code Interpreter uses a **streaming response model**. When you call
`InvokeCodeInterpreter`, the response includes an `EventStream` that yields events as code
executes:

```python
response = client.invoke_code_interpreter(
    codeInterpreterIdentifier='...',
    sessionId='...',
    name='executeCode',
    arguments={
        'code': generated_code,
        'language': 'python'
    }
)

# Stream events in real-time
for event in response['stream']:
    if 'result' in event:
        result = event['result']
        # Track: code was executed, capture output
        for content in result.get('content', []):
            if content['type'] == 'text':
                print(f"Output: {content['text']}")
        # Check structured content for execution metadata
        structured = result.get('structuredContent', {})
        if structured:
            print(f"Execution time: {structured.get('executionTime')}ms")
            print(f"Exit code: {structured.get('exitCode')}")
```

### Key tracking points

1. **Before invocation**: Log the code being sent (this is your pre-execution scan point)
2. **During streaming**: Each `result` event gives you real-time execution output
3. **After completion**: The final event contains `structuredContent` with execution metadata

## 4. Exporting Generated Code

### To S3

```python
import boto3, json
from datetime import datetime

s3 = boto3.client('s3')

def export_to_s3(bucket, session_id, code, results, scan_report):
    timestamp = datetime.utcnow().isoformat()
    prefix = f"code-interpreter/{session_id}/{timestamp}"

    # Save the generated code
    s3.put_object(
        Bucket=bucket,
        Key=f"{prefix}/generated_code.py",
        Body=code.encode('utf-8'),
        ContentType='text/x-python'
    )

    # Save execution results
    s3.put_object(
        Bucket=bucket,
        Key=f"{prefix}/execution_results.json",
        Body=json.dumps(results).encode('utf-8'),
        ContentType='application/json'
    )

    # Save scan report
    s3.put_object(
        Bucket=bucket,
        Key=f"{prefix}/scan_report.json",
        Body=json.dumps(scan_report).encode('utf-8'),
        ContentType='application/json'
    )
```

### To CloudWatch Logs

```python
import boto3, json, time

logs_client = boto3.client('logs')
LOG_GROUP = '/agentcore/code-interpreter/generated-code'

def export_to_cloudwatch(session_id, code, results, scan_report):
    stream_name = f"session-{session_id}"

    # Create log stream (idempotent)
    try:
        logs_client.create_log_stream(logGroupName=LOG_GROUP, logStreamName=stream_name)
    except logs_client.exceptions.ResourceAlreadyExistsException:
        pass

    events = [
        {'timestamp': int(time.time() * 1000), 'message': json.dumps({
            'event': 'code_generated',
            'session_id': session_id,
            'code': code,
            'results': results,
            'scan_findings': scan_report
        })}
    ]

    logs_client.put_log_events(
        logGroupName=LOG_GROUP,
        logStreamName=stream_name,
        logEvents=events
    )
```

## 5. When Can You Get the Generated Code?

| Timing | Method | What You Get |
|--------|--------|-------------|
| **Before execution** | Intercept the `code` argument before calling `invoke_code_interpreter` | The raw LLM-generated code (best for pre-scan) |
| **During execution** | Stream events from the `EventStream` response | Real-time stdout/stderr, partial results |
| **After execution** | Final stream event + `structuredContent` | Complete output, exit code, execution time |

**Key insight**: The code itself is available **before** it reaches the Code Interpreter because
your application constructs the `arguments.code` parameter. This is the ideal interception point
for scanning. The execution results stream back in real-time during the session.

## 6. Observability with CloudWatch

AgentCore provides built-in observability:

- **Session-level metrics**: Available in CloudWatch GenAI Observability dashboard
- **Traces and spans**: Instrument with AWS Distro for OpenTelemetry (ADOT) for detailed
  execution traces
- **Built-in tool metrics**: Memory, gateway, and tool metrics viewable in CloudWatch

For custom observability, instrument your agent code with ADOT to capture:
- Code generation events as spans
- Scan results as span attributes
- Export operations as child spans

## 7. Summary of Recommendations

1. **Always scan before execution**: Intercept code before `InvokeCodeInterpreter` and run Bedrock Guardrails + Bandit/Semgrep
2. **Use Bedrock Guardrails as the first layer**: The ApplyGuardrail API detects harmful intent, PII, prompt attacks, and denied topics natively — no custom rules needed
3. **Stream and log in real-time**: Use the EventStream to capture execution events as they happen
4. **Archive everything**: Export code + results + scan reports to S3 for compliance
5. **Use CloudWatch for alerting**: Set up metric filters on scan findings for real-time alerts
6. **Leverage sandbox isolation**: The Code Interpreter's sandbox is your last line of defense
7. **Implement ADOT tracing**: For end-to-end observability across the agent lifecycle
