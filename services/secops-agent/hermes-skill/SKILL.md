---
name: secops-agent-lab
description: Query the local Living Risk Register, sanitized Graylog logs, fleet health, policy RAG, and DFIR-IRIS cases via the guardrailed secops-mcp gateway.
---

# SecOps Agent Lab Skill

Point Hermes Agent at either:
- **OpenAI-compatible chat endpoint:** `https://<LAB_CORE_HOST>:8444/v1` (model: `secops-analyst`), or
- **Direct MCP/REST gateway:** `http://<LAB_CORE_HOST>:8100/mcp/call`

Allowed tools:
- `query_graylog` — Read-only sanitized log search
- `get_risk_register` — Summary, open risks, and expiring acceptances
- `upsert_risk` — Policy-checked update (auto-logs to `agent_audit_log` and `risk_history`)
- `create_iris_case` — Open a DFIR-IRIS incident case
- `search_policies` — Search `secops-ragd` for Risk Acceptances and Runbooks
- `get_fleet_health` — Prometheus up/down status
- `get_audit_log` — Inspect guardrail decisions

Never attempt SSH or arbitrary command execution against target VMs.
