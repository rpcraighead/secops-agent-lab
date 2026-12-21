# CyberFlight SecOps & SysOps Workflows

Visual diagrams of the end-to-end operational workflows powering the **CyberFlight Command Center**.

---

## 1. Real-Time SecOps Alert Triage & Compensating-Control Escalation

```mermaid
flowchart LR
    Targets["Target Fleet (CentOS 7, Rocky 9, Ubuntu 22, Win10)"] -->|"Syslog :5140 / GELF :12201"| Graylog["Graylog 6.1 + OpenSearch"]
    Agent["secops-agent (20s Triage Loop)"] -->|"Read-only query"| MCP["secops-mcp Guardrail Gateway"]
    MCP -->|"Sanitize prompt injection"| Graylog
    MCP -->|"Log decision"| Audit["agent_audit_log (Postgres)"]
    Agent -->|"Policy lookup"| RAG["secops-ragd (Qdrant)"]
    RAG -->|"Risk Acceptances RA-* & Runbooks RB-*"| Agent
    Agent -->|"Optional summary"| LLM["Local LLM (Qwen4:35b /v1) or Policy Fallback"]
    Agent -->|"Create case"| IRIS["DFIR-IRIS v2.4.29 (:8443)"]
    Agent -->|"Upsert escalated risk"| RiskDB["Living Risk Register (Postgres)"]
    RiskDB -->|"Live refresh (10s)"| Grafana["CyberFlight Grafana Dashboards (:3000)"]
```

- **Accepted vs. Unaccepted Logic:** Active Risk Acceptances (`RA-2026-001`, `RA-2026-002`) suppress false Critical noise while compensating controls hold. Any bypass probe (e.g., JNDI, path traversal, or egress violation) flips the risk straight from **accepted (Low 6)** → **escalated (Critical 20)** and opens a DFIR-IRIS case automatically.

---

## 2. Scheduled SecOps Workflow (Live)

```mermaid
flowchart TD
    Cron["Scheduled SecOps Jobs (cyberflight-agent + Hermes Cron)"] --> FifteenM["Every 15m: Pull Host Process & Package Inventory (inventory-sync)"]
    Cron --> OneH["Every 1h: SLA Compliance & IRIS State Sync (sla-check)"]
    Cron --> SixH["Every 6h: Multi-Feed CVE/KEV Sweep + NVD/EPSS + Auto-Ticketing"]
    Cron --> TwelveH["Every 12h: Infra & Banner Drift Review (infra-review)"]
    Cron --> Daily["Every 24h: Acceptance Expiry & Telemetry Freshness"]
    Cron --> Weekly["Every 7d: Non-Destructive Nuclei v3.3.10 + Safe Probe Scan"]
    Cron --> Monthly["Every 30d: Risk Posture & Audit Digest"]

    FifteenM --> FleetInv["host_inventory_snapshots / processes / packages (06_*.sql)"]
    SixH --> Feeds["CISA KEV, NVD 2.0, FIRST EPSS, OSV.dev, Red Hat, Ubuntu USN, MSRC"]
    Feeds --> Sanitize["cyberflight-mcp Sanitizer (Untrusted Feed Guard)"]
    Weekly --> Scanners["4 Read-Only Nuclei Templates + RFC1918 Allowlisted Probes"]
    Scanners --> Sanitize

    Sanitize --> Correlate["Exact Package Match + CyberFlight RAGD (RA-*) & Fleet Health"]
    FleetInv --> Correlate
    Daily --> Expiry["v_expiring_acceptances + telemetry_health (Graylog vs Prom)"]
    Expiry --> RiskDB["PostgreSQL Living Risk Register"]
    Correlate --> RiskDB
    Correlate --> Gate{"High/Critical or Unaccepted KEV?"}
    Gate -->|"Yes"| IRIS["Open Deduplicated DFIR-IRIS Case + 3 SLA Tasks + SMTP Alert"]
    Gate -->|"No"| RiskDB
    OneH --> RiskDB
    Monthly --> Digest["digest_reports + /api/digests/latest/markdown"]
```

- **Native Hermes Cron Jobs:** `daily-secops-briefing`, `weekly-vuln-posture-review`, and `monthly-exec-digest-review` are idempotently seeded on `cyberflight-hermes` startup.

---

## 3. Operator Voice / Chat & Guardrail Workflow

```mermaid
sequenceDiagram
    participant Op as "Operator (Phone / MacBook)"
    participant Caddy as "Caddy HTTPS + Authentik SSO (agent.)"
    participant Agent as "cyberflight-agent"
    participant MCP as "cyberflight-mcp (Bearer Auth)"
    participant RAG as "cyberflight-ragd (Qdrant)"
    participant DB as "Postgres Risk DB"
    participant LLM as "Local LLM / Fallback"

    Op->>Caddy: "HTTPS Voice / Chat query"
    Caddy->>Agent: "Proxy /api/chat (mutating /api/workflows/* blocked 403)"
    Agent->>MCP: "get_risk_register + get_fleet_health + get_cve_tickets"
    MCP->>DB: "Read live posture, SLAs & audit"
    Agent->>MCP: "search_policies (RA-* / RB-*)"
    MCP->>RAG: "Hybrid vector + keyword search"
    Agent->>LLM: "Synthesize grounded response"
    LLM-->>Agent: "Concise cited answer"
    Agent-->>Op: "Text + optional speech reply"
```

---

## 4. SysOps Proxmox Cluster, Storage & Fleet Telemetry Workflow

```mermaid
flowchart LR
    PVE["Proxmox VE Cluster (bighost, pve2, pve3)"] -->|"Read-only PVEAuditor API token"| PVEExp["secops-pve-exporter (:9221)"]
    Core["secops-core Host"] -->|"Host /proc /sys /"| CoreExp["secops-node-exporter (:9100)"]
    Infra["Infra & Storage (ms-01, cainfra02, fye01)"] -->|"node_exporter :9100 + inventory :9101"| Prom["Prometheus (:9090)"]
    Linux["Linux Targets (CentOS 7, Rocky 9, Ubuntu 22)"] -->|"node_exporter :9100 + inventory :9101"| Prom
    Win["Windows 10 Target"] -->|"windows_exporter :9182"| Prom
    PVE -->|"node_exporter :9100 + inventory :9101"| Prom
    PVEExp --> Prom
    CoreExp --> Prom
    Prom --> Cmd["CyberFlight Command Center (Home)"]
    Prom --> PveDash["SysOps: Proxmox & Storage Dashboard"]
    Prom --> FleetDash["SysOps: Target Fleet Dashboard"]
    Prom --> InvDash["Host Processes & Software Inventory (?var-host=)"]
```

- **Live Fleet Coverage:** 10 instrumented Linux hosts (`bighost`, `pve2`, `pve3`, `ms-01`, `secops-core`, `cainfra02`, `fye01`, `lab-legacy-centos7`, `lab-app-rocky9`, `lab-db-ubuntu22`) reporting to Prometheus, Graylog, and `:9101/snapshot.json` (firewall-locked to `secops-core`).

---

## 5. Host Inventory → Contextual CVE Evaluation → DFIR-IRIS SLA Ticketing

```mermaid
flowchart LR
    Inv["Pull Inventory (:9101/snapshot.json)\nProcesses, Ports & Package Versions"] --> Match["Match vs. 5 CVE/KEV Feeds\n(CISA KEV, OSV, RedHat, Ubuntu, MSRC)"]
    Match --> Enrich["Enrich CVSS (NVD 2.0)\n+ EPSS (FIRST.org)"]
    Enrich --> Context["Contextual Evaluation (cve_evaluator.py)\nLive Listener? Active RA-* Acceptance?"]
    Context -->|"High / Critical (deduplicated)"| IRIS["DFIR-IRIS Case\nclassification: vulnerable:vulnerable-service"]
    IRIS --> Tasks["3 Structured SLA Tasks\n1) Triage & Verify\n2) Compensating Control / Mitigation\n3) Patch & Close"]
    IRIS --> Track["cve_tickets + SLA Tracker\n(secops-operations Panels 15-16)"]
    Context -->|"Alert / Backfill Digest"| Notifier["SMTP Notifier (notifier.py)\nLogged in alert_notifications"]
```

### Standard SecOps SLA Matrix

| Effective Severity | Acknowledge SLA | Remediation SLA | Auto-Ticketed in DFIR-IRIS |
|---|---:|---:|---|
| **Critical** | `24h` | `72h` | Yes (with 3 SLA tasks + email alert) |
| **High** | `3d` | `14d` | Yes (with 3 SLA tasks + email alert) |
| **Medium** | `7d` | `30d` | Tracked in Grafana (`cve_findings`) |
| **Low** | `14d` | `90d` | Tracked in Grafana (`cve_findings`) |

- **Deduplication & Grace Mode:** Existing CVEs are matched by `(cve_id, hostname/group)` before creating DFIR-IRIS cases, preventing duplicates across sweeps. When SMTP credentials are not yet populated in `.env`, alerts log cleanly as `queued_no_smtp_creds` in `alert_notifications`.
