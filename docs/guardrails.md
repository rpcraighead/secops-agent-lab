# Guardrails & Safety Controls

The `secops-mcp` gateway enforces hard, deterministic controls between the LLM/agent and lab systems:

1. **Zero Target Execution:** No tool grants SSH, WinRM, or command execution on target VMs.
2. **Scoped API Tokens:**
   - Graylog: read-only search queries only.
   - PostgreSQL: restricted to the `risk_register` database.
   - DFIR-IRIS: alert/case creation and read endpoints only.
3. **Indirect Prompt-Injection Sanitization (`services/secops-mcp/guardrails.py`):**
   - Incoming log snippets are scanned and neutralized for common prompt-injection markers (e.g., `ignore previous instructions`, `system:`, `<|im_start|>`, tool-call spoofing).
   - Risky fields are truncated to safe lengths and marked `untrusted_log_data`.
   - Every detection is recorded in `agent_audit_log` with `guardrail_flag = 'prompt_injection_suspected'`.
4. **Input Validation & Bounds Checking:**
   - Likelihood and impact scores are strictly clamped to `1–5`.
   - Allowed statuses are restricted to `unaccepted`, `accepted`, `mitigating`, `escalated`, and `closed`.
5. **Immutable Audit Trail:**
   - Every tool invocation (caller, tool name, sanitized arguments summary, decision `allowed`/`sanitized`/`blocked`, and outcome) is appended to `agent_audit_log` and displayed live on the Grafana Living Risk Register dashboard.
6. **Public-Repo Sanitization:**
   - No real internal IPs, passwords, API tokens, or employer references are committed to Git.
