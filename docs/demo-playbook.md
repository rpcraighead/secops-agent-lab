# Live Demo Playbook

## Pre-Demo Check

1. Verify containers are healthy: `make verify`
2. Sign in **once** at **Authentik SSO** (`https://auth.lab.rpc-cyberflight.com`) via Google OAuth so all downstream tabs auto-login seamlessly:
   - Grafana Command Center: `https://cmd.lab.rpc-cyberflight.com/d/cyberflight-command-center`
   - Grafana Host Inventory: `https://cmd.lab.rpc-cyberflight.com/d/host-inventory`
   - Grafana Living Risk Register: `https://cmd.lab.rpc-cyberflight.com/d/living-risk-register`
   - Grafana SecOps Ops / Tickets / SLAs: `https://cmd.lab.rpc-cyberflight.com/d/secops-operations`
   - DFIR-IRIS SOC Cases: `https://iris.lab.rpc-cyberflight.com`
   - Graylog SIEM: `https://logs.lab.rpc-cyberflight.com`
   - Voice & Chat Console: `https://agent.lab.rpc-cyberflight.com`
   - Hermes Agent Runtime: `https://hermes.lab.rpc-cyberflight.com`

## 5-Step End-to-End Demo Walkthrough

### Step 1 — Command Center & Baseline Posture
Open `https://cmd.lab.rpc-cyberflight.com/d/cyberflight-command-center` to show fleet KPIs, storage pools, active risks, and guardrail audit activity. Then ask the Voice Console (`https://agent.lab.rpc-cyberflight.com`):
> *"What is our highest unaccepted risk right now?"*

Expected response highlights unaccepted EOL targets (`lab-legacy-centos7` / `lab-legacy-win10`) and critical active KEVs.

### Step 2 — Fleet Process & Software-Version Inventory
Open `https://cmd.lab.rpc-cyberflight.com/d/host-inventory` (toggle `?var-host=bighost`, `ms-01`, `lab-app-rocky9`, `lab-legacy-centos7`). Point out pull-only `:9101` collectors capturing exact running processes, listening ports, and installed packages matched to CVE advisories.

### Step 3 — Contextual CVE Evaluation, Living Risk Register & DFIR-IRIS SLA Tickets
1. Open **Living Risk Register** (`living-risk-register`) and ask the Voice Console:
   > *"Why isn't the legacy Tomcat app on Rocky 9 marked Critical?"*
   The agent cites **`RA-2026-001`**, showing how compensating controls reduce Inherent **16** → Residual **6**.
2. Open **SecOps Operations** (`secops-operations`) Panels **15–16** (*CVE Remediation Tickets & SLA Tracker* and *Email Alert Notification Log*).
3. Drill into **DFIR-IRIS** (`https://iris.lab.rpc-cyberflight.com`):
   - Accepted KEV with human control-validation task (`CVE-2025-24813`, Tomcat on `lab-app-rocky9`, `RA-2026-001`).
   - Unaccepted Critical KEV on EOL host (`CVE-2026-123158`, OpenSSH on `lab-legacy-centos7`, `24h/72h` SLA).
   - Inspect the **3 structured SLA tasks** attached to each case (Triage & Verify, Compensating Control / Mitigation, Patch & Close).

### Step 4 — Live Control-Bypass Escalation
Run from your terminal (with `.env` loaded):
```bash
bash demo/trigger_control_bypass.sh
```
Within ~20–30 seconds:
1. Graylog (`https://logs.lab.rpc-cyberflight.com`) ingests simulated JNDI/path-traversal + unauthorized egress violation logs from `lab-app-rocky9`.
2. `cyberflight-agent` detects the `RA-2026-001` compensating-control failure.
3. PostgreSQL updates `RISK-003` to **`escalated`** (**Residual 20 — Critical**).
4. Grafana's **Living Risk Register** flips red in real time and logs the action in **Agent Guardrail Audit Trail**.
5. A new incident case appears in **DFIR-IRIS** and links directly inside the Grafana table row.

### Step 5 — Autonomous Operations & Monthly Executive Digest
- Open `https://hermes.lab.rpc-cyberflight.com` to show native Authentik OIDC and the 3 scheduled cron jobs (`daily-secops-briefing`, `weekly-vuln-posture-review`, `monthly-exec-digest-review`).
- Open `https://agent.lab.rpc-cyberflight.com/api/digests/latest/markdown` (read-only) to show the deterministic monthly risk & guardrail digest; note that mutating `/api/workflows/*` routes intentionally return `403 Forbidden` externally via Caddy.

### Bonus Scenarios
- **SSH brute force on EOL CentOS 7:** `bash demo/trigger_ssh_bruteforce.sh`
- **Suspicious encoded PowerShell on Windows 10:** run `demo/trigger_win10_powershell.ps1` on the Windows target
- **Prompt injection test:** `demo/trigger_control_bypass.sh` includes a benign marker string demonstrating `guardrails.py` sanitization in `agent_audit_log`.

### Reset After Demo
```bash
make reset-demo
```
