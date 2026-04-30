# Customer Response: Code Scanning & Observability for AgentCore Code Interpreter

---

## 1. Code Scanning Recommendations for LLM-Generated Code

### What the Code Interpreter Already Provides

AgentCore Code Interpreter runs all LLM-generated code inside **isolated sandbox containers**.
This means even if the LLM produces malicious or poorly written code, it cannot escape the
sandbox to affect your broader AWS environment. The service also provides:

- **Configurable network isolation** — you can choose "Sandbox" mode (no external network
  access) or "Public" mode (controlled internet access). Sandbox mode is the strongest posture
  for untrusted code.
- **Resource constraints** — CPU and memory limits per session prevent runaway code from
  consuming excessive resources.
- **IAM-based access controls** — fine-grained permissions govern who can create Code
  Interpreters, start sessions, and invoke code execution.
- **AWS CloudTrail logging** — every API call (CreateCodeInterpreter, InvokeCodeInterpreter,
  StartCodeInterpreterSession, etc.) is recorded in CloudTrail for audit purposes.
- **Automatic cleanup** — session-scoped file storage is temporary and cleaned up when the
  session ends.

### What Additional Scanning Is Recommended

While the sandbox provides strong runtime isolation, it does not inspect the *content* of the
generated code itself. We recommend a **three-layer scanning approach**:

**Layer 1 — Pre-Execution Static Analysis (highest value)**

Before the generated code is sent to the Code Interpreter for execution, intercept it and run
static analysis tools. This is the most impactful layer because you can **block dangerous code
before it ever runs**. Recommended tools:

- **Bandit** — a Python-focused security linter that detects common vulnerabilities such as use
  of `eval()`, `exec()`, hardcoded passwords, insecure hash functions, and subprocess injection
  risks.
- **Semgrep** — a pattern-based static analysis tool that supports custom rules. You can write
  organization-specific rules (e.g., "no network calls allowed," "no file access outside /tmp").
  Supports Python, JavaScript, and TypeScript.
- **Amazon CodeGuru Reviewer** — an ML-powered code review service that can detect security
  issues, resource leaks, and concurrency bugs.
- **Amazon Bedrock Guardrails** — now supports the code domain, allowing you to filter
  undesirable content within code elements including prompts, comments, variables, function
  names, and string literals.

The checks to perform at this layer include:

- Dynamic code execution patterns (`eval()`, `exec()`, `__import__()`)
- OS command execution (`os.system()`, `os.popen()`, `subprocess.run()`)
- Hardcoded credentials (AWS access keys, passwords, API tokens)
- Network requests (if running in Sandbox mode, these would fail anyway, but flagging them
  indicates the LLM may be attempting unintended behavior)
- Path traversal attempts (file access using `../` or absolute paths like `/etc/passwd`)
- Dynamic imports that could load unexpected modules

**Layer 2 — Runtime Monitoring (during execution)**

While code is executing, the Code Interpreter returns a **streaming response** (EventStream).
Monitor this stream for:

- Error flags (`isError: true` in the response)
- Suspicious stderr output
- Unexpectedly long execution times (available in `structuredContent.executionTime`)
- Non-zero exit codes

**Layer 3 — Post-Execution Audit (after execution)**

After execution completes, archive everything for compliance and deeper analysis:

- The generated code itself
- Execution output (stdout, stderr, exit code, execution time)
- Pre-execution scan reports
- Session metadata (session ID, timestamps, Code Interpreter ID)

This archived data can then be fed into deeper analysis tools like SonarQube, CodeGuru, or
custom compliance checks on a scheduled basis.

---

## 2. Event Tracking — How to Detect Code Generation During a Session

### The Key Insight

The AgentCore Code Interpreter does **not** generate code itself — the LLM (e.g., Claude)
generates the code, and your application passes it to the Code Interpreter for execution via
the `InvokeCodeInterpreter` API. This means **your application always has access to the
generated code before it is executed**, because your code constructs the API call.

### Three Tracking Points

**Before Execution (Pre-Invocation)**

Your application builds the `arguments` parameter for `InvokeCodeInterpreter`, which includes
the `code` field. This is the moment you have the raw LLM-generated code. At this point you
can:

- Log the code to your tracking system
- Run static analysis / scanning
- Decide whether to proceed with execution or block it

**During Execution (Streaming)**

When you call `InvokeCodeInterpreter`, the response contains an `EventStream`. As the code
executes inside the sandbox, the stream yields events in real-time. Each event contains:

- `result.content` — text output (stdout from the code)
- `result.structuredContent` — metadata including `stdout`, `stderr`, `exitCode`, and
  `executionTime`
- `result.isError` — boolean flag indicating if an error occurred

You can iterate over this stream and process each event as it arrives, giving you real-time
visibility into what the code is doing.

**After Execution (Post-Completion)**

The final event in the stream contains the complete execution results. At this point you have:

- The full stdout/stderr output
- The exit code (0 for success, non-zero for failure)
- The total execution time in milliseconds
- Whether the execution resulted in an error

### How to Implement Tracking

The recommended approach is to build a thin wrapper around the `InvokeCodeInterpreter` call
that:

1. Captures the code from the `arguments` dict before the API call
2. Iterates the EventStream and logs each event as it arrives
3. Consolidates the final results after the stream completes
4. Optionally registers callback functions that are notified at each phase

This wrapper pattern gives you a single place to add scanning, logging, alerting, and export
logic without modifying the rest of your agent code.

### Built-In Observability

AgentCore also provides built-in observability through CloudWatch:

- **Session-level metrics** are available by default in the CloudWatch GenAI Observability
  dashboard for agents running in AgentCore Runtime.
- **Traces and spans** can be captured by instrumenting your agent code with the AWS Distro
  for OpenTelemetry (ADOT) SDK. This gives you detailed execution traces showing each tool
  invocation, its timing, and its inputs/outputs.
- **Built-in tool metrics** for Code Interpreter (and other AgentCore tools like Memory and
  Gateway) are automatically published to CloudWatch.

---

## 3. Exporting Generated Code to S3 and CloudWatch

### Saving Code to S3

**Can you store code in S3 without custom code?**

**No — there is no built-in, native feature in AgentCore Code Interpreter that automatically
exports generated code to an S3 bucket.** The Code Interpreter is designed to execute code in
a sandbox and return results via the API response stream. It does not have a built-in "save
to S3" toggle.

However, there are two approaches to get code into S3:

**Approach A — Application-Level Export (Recommended)**

Since your application has access to the generated code before execution (it's in the
`arguments.code` parameter you pass to `InvokeCodeInterpreter`), you can use the S3 SDK
(`boto3`) to write the code to an S3 bucket at any point in the lifecycle. This is the
approach demonstrated in our test project. You would:

1. Capture the code string from the arguments before calling `InvokeCodeInterpreter`
2. After execution, capture the results from the EventStream
3. Use `s3.put_object()` to write the code, results, and any scan reports to your S3 bucket
4. Organize by session ID and timestamp for easy retrieval

This approach gives you full control over what gets stored, the S3 key structure, metadata
tags, and when the export happens (real-time per execution or batch at end of session).

**Approach B — CloudWatch Logs to S3 via Subscription**

If you are already sending execution data to CloudWatch Logs (see below), you can set up a
**CloudWatch Logs subscription** to automatically stream log data to S3 via:

- **CloudWatch Logs S3 export task** — for periodic batch exports
- **Amazon Data Firehose** — for near-real-time streaming from CloudWatch Logs to S3

This avoids writing direct S3 export code in your application, but requires CloudWatch Logs
as an intermediary.

**Approach C — Within the Sandbox (Limited)**

The Code Interpreter sandbox supports AWS CLI commands and can access S3 if the execution
role has the appropriate permissions and the Code Interpreter is configured with "Public"
network mode. This means the *executed code itself* could write files to S3 from within the
sandbox. However, this only captures files the code produces — not the source code itself.
It also requires Public network mode, which reduces the security isolation.

### Saving Code to CloudWatch Logs

Similar to S3, there is **no built-in automatic export of generated code to CloudWatch Logs**.
The built-in observability publishes session-level metrics and (with ADOT instrumentation)
traces, but not the raw generated code content.

To export generated code to CloudWatch Logs, your application would:

1. Create a dedicated Log Group (e.g., `/agentcore/code-interpreter/generated-code`)
2. Create a Log Stream per session (e.g., `session-{sessionId}`)
3. Write structured JSON log events containing the code, execution results, and scan findings
4. Set a retention policy on the Log Group for cost management

Once the data is in CloudWatch Logs, you can:

- Create **Metric Filters** to alert on specific patterns (e.g., scan findings with HIGH
  severity)
- Use **CloudWatch Logs Insights** to query across sessions
- Set up **CloudWatch Alarms** based on the metric filters
- Export to S3 via subscription filters for long-term archival

---

## 4. When Can You Get the Generated Code — During or After the Session?

**Both.** Here is the breakdown:

| Timing | What Is Available | Best Use |
|--------|-------------------|----------|
| **Before execution** | The raw LLM-generated code (from the `arguments.code` parameter your application constructs) | Pre-execution scanning, real-time logging, deciding whether to block execution |
| **During execution** | Real-time streaming output (stdout, stderr) from the EventStream as the code runs inside the sandbox | Live monitoring, real-time dashboards, early error detection |
| **After execution** | Complete output, exit code, execution time from the final stream event's `structuredContent` | Post-execution audit, archival to S3, comprehensive reporting |

### Important Clarification

The **source code** (what the LLM generated) is always available **before** execution because
your application is the one that passes it to the `InvokeCodeInterpreter` API. You are not
waiting for the Code Interpreter to "give you" the code — you already have it.

What streams back **during** execution is the *output* of running that code (print statements,
computation results, errors). And **after** execution, you get the consolidated metadata
(total execution time, final exit code).

So the answer is: you can capture and export the generated code at any point, but the most
natural and recommended point is **before execution** — right before you call
`InvokeCodeInterpreter`. This is also the ideal moment to scan it.

---

## 5. Bedrock Guardrails Integration (ApplyGuardrail API)

In addition to Bandit and custom regex patterns, the project now integrates the **Amazon
Bedrock Guardrails ApplyGuardrail API** as a native AWS scanning layer. This gives you both
open-source static analysis and managed AWS content filtering in a single pipeline.

### What Bedrock Guardrails Detects in Code

Bedrock Guardrails expanded to support the **code domain** (Standard Tier), covering 12
programming languages including Python, JavaScript, TypeScript, Java, C#, C++, PHP, Shell,
HTML, SQL, C, and Go. It detects:

- **Harmful content in code**: misconduct (keyloggers, malware), violence (disabling safety
  systems), sexual content, insults, and hate speech — even when embedded in code comments,
  variable names, function names, or string literals.
- **Prompt attacks**: jailbreak attempts, prompt injection disguised as code, and prompt
  leakage attempts that try to extract system prompts.
- **PII in code**: credentials, email addresses, names, phone numbers, AWS access keys, and
  other personally identifiable information found in code comments, variables, or strings.
- **Denied topics**: organization-specific restrictions you define (e.g., "no database
  clustering code," "no CLI tool creation," "no git clone operations").
- **Custom word filters**: block specific terms or profanity in generated code.

### How It Works in the Pipeline

The scanning pipeline now runs three layers in order:

1. **Bedrock Guardrails** (ApplyGuardrail API) — fast, native AWS check. If the guardrail
   intervenes (returns `GUARDRAIL_INTERVENED`), the code is blocked immediately.
2. **Bandit** — Python static security analysis for vulnerabilities like `eval()`, insecure
   hashing, and subprocess injection.
3. **Custom patterns** — regex-based checks for organization-specific rules.

All three layers run regardless of whether earlier layers block, so the full scan report is
always available for audit purposes.

### Setup Requirements

To enable the Guardrails layer:

1. **Create a Guardrail** in the Amazon Bedrock console:
   - Enable **cross-Region inference (CRIS)** — required for code domain support.
   - Select **Standard Tier** under Content Filters.
   - Enable the content filter categories you want (misconduct, violence, etc.).
   - Optionally configure: denied topics, PII filters, word filters, prompt attack detection.
   - Publish the guardrail and note the **Guardrail ID** and **version number**.

2. **Add IAM permissions** for the caller:
   - `bedrock:ApplyGuardrail` on the guardrail resource ARN.

3. **Configure the scanner** with the guardrail ID:
   - In `config.yaml`, set `scanning.guardrail_id` and `scanning.guardrail_version`.
   - Or pass `--guardrail-id` on the command line.

### What This Means for the Customer

- **No custom scanning logic needed for content safety** — Bedrock Guardrails handles harmful
  content detection, PII masking, and topic restrictions as a managed service.
- **Complements static analysis** — Guardrails catches semantic threats (malicious intent in
  code) that regex patterns and Bandit cannot detect. Bandit catches structural vulnerabilities
  (insecure function usage) that Guardrails does not focus on.
- **Single pipeline, unified report** — all findings from all three layers are merged into one
  scan report with consistent severity levels, making it easy to export to S3/CloudWatch.
- **Configurable enforcement** — you can run Guardrails in detect-only mode or block mode
  depending on your risk tolerance.

---

## Summary of Checks and Actions

| Requirement | How to Achieve | Custom Code Needed? |
|-------------|---------------|---------------------|
| Scan generated code for security issues | Intercept code before `InvokeCodeInterpreter`, run Bandit/Semgrep | Yes — wrapper around the API call |
| Scan code with native AWS guardrails | Use the `ApplyGuardrail` API (Bedrock Guardrails, Standard Tier) to detect harmful content, PII, prompt attacks, and denied topics in code | **Minimal** — create guardrail in console, pass guardrail ID to scanner |
| Track code generation events in real-time | Iterate the EventStream from `InvokeCodeInterpreter` response | Yes — event processing loop |
| Export code to S3 | Use `s3.put_object()` from your application, or CloudWatch Logs → Firehose → S3 | Yes (direct) or partial (via Firehose) |
| Export code to CloudWatch Logs | Use `logs.put_log_events()` from your application | Yes |
| Get code during session | Stream the EventStream in real-time | Yes — iterate the stream |
| Get code after session | Capture from the final stream event or from your pre-execution log | Yes — store before/after |
| Audit API calls | AWS CloudTrail (built-in, no custom code) | **No** |
| Session-level metrics in CloudWatch | Built-in for AgentCore Runtime agents | **No** |
| Detailed traces and spans | Instrument with ADOT SDK | Yes — SDK instrumentation |
| Content-level code filtering | Amazon Bedrock Guardrails (code domain support) | **No** (configuration only) |

---

## References

- [AgentCore Code Interpreter Developer Guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-tool.html)
- [Code Interpreter Resource and Session Management](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-resource-session-management.html)
- [AgentCore Observability](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/observability-telemetry.html)
- [InvokeCodeInterpreter API Reference (boto3)](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/bedrock-agentcore/client/invoke_code_interpreter.html)
- [Amazon Bedrock Guardrails — Code Domain Support](https://aws.amazon.com/blogs/machine-learning/amazon-bedrock-guardrails-expands-support-for-code-domain/)
- [Introducing AgentCore Code Interpreter (AWS Blog)](https://aws.amazon.com/blogs/machine-learning/introducing-the-amazon-bedrock-agentcore-code-interpreter/)
