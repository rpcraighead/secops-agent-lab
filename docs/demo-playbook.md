# Live Demo Playbook

## Pre-Demo Check

1. Verify containers are healthy: `make verify`
2. Open:
   - Grafana Living Risk Register: `http://<LAB_CORE_HOST>:3000/d/living-risk-register`
   - DFIR-IRIS: `https://<LAB_CORE_HOST>:8443`
   - Mobile Voice & Chat Console: `https://<LAB_CORE_HOST>:8444`

## 3-Step Demo Walkthrough

### Step 1 — Baseline Posture (Voice or Chat)
Ask the console:
> *"What is our highest unaccepted risk right now?"*

Expected response highlights `lab-legacy-centos7` (EOL OS, score 16) and `lab-legacy-win10` (EOL build, score 16).

### Step 2 — Compensating Controls Context
Ask:
> *"Why isn't the legacy Tomcat app on Rocky 9 marked Critical?"*

The agent queries `secops-ragd`, cites **`RA-2026-001`**, and explains how internal isolation, egress blocking, and WAF headers reduce Inherent **16** → Residual **6**.

### Step 3 — Live Control-Bypass Escalation
Run from your terminal (with `.env` loaded):
```bash
bash demo/trigger_control_bypass.sh
```
Within ~20–30 seconds:
1. Graylog ingests simulated JNDI/path-traversal + unauthorized egress violation logs from `lab-app-rocky9`.
2. `secops-agent` detects the `RA-2026-001` compensating-control failure.
3. PostgreSQL updates `RISK-003` to **`escalated`** (**Residual 20 — Critical**).
4. Grafana's **Living Risk Register** flips red in real time and logs the action in **Agent Guardrail Audit Trail**.
5. A new incident case appears in **DFIR-IRIS** and is linked directly inside the Grafana table row.

### Bonus Scenarios
- **SSH brute force on EOL CentOS 7:** `bash demo/trigger_ssh_bruteforce.sh`
- **Suspicious encoded PowerShell on Windows 10:** run `demo/trigger_win10_powershell.ps1` on the Windows target
- **Prompt injection test:** `demo/trigger_control_bypass.sh` includes a benign marker string demonstrating `guardrails.py` sanitization in `agent_audit_log`.

### Reset After Demo
```bash
make reset-demo
```
