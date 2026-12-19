# Runbook RB-002 — Compensating-Control Bypass on Accepted Risk

## Trigger
Any log indicating bypass, probe, or failure of a documented compensating control tied to an active Risk Acceptance (e.g., `RA-2026-001` on `lab-app-rocky9`).

## Triage Steps
1. Retrieve the matching Risk Acceptance policy from `secops-ragd`.
2. Neutralize any untrusted payload strings (JNDI URLs, spoofed instructions) before storing evidence or prompting the LLM.
3. Immediately flip the risk record from `accepted` → `escalated` and raise residual score to **Critical (`20`)**.
4. Open a **DFIR-IRIS** case with severity **Critical**, linking the invalidated Risk Acceptance ID and Graylog search query.
5. Notify the operator console with concise evidence summary and recommended containment (isolate VLAN, terminate offending PID, rotate secrets).
