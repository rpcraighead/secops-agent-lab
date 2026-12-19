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

## 2. Scheduled SecOps Workflow (Planned Roadmap)

```mermaid
flowchart TD
    Cron["Scheduled SecOps Jobs"] --> Hourly["Hourly / Daily: CVE & CISA KEV Sweep"]
    Cron --> Daily["Daily: Acceptance Expiry & Telemetry Check"]
    Cron --> Weekly["Weekly: Infra Drift & Safe Vuln Scan"]
    Cron --> Monthly["Monthly: Risk Trend & Audit Digest"]

    Hourly --> Feeds["Authoritative Feeds (CISA KEV, NVD 2.0, OSV, Red Hat/Rocky, Ubuntu USN, MSRC)"]
    Feeds --> Sanitize["secops-mcp Sanitizer (Untrusted Feed Guard)"]
    Weekly --> Scanners["Non-Destructive Scanners (Trivy / Nuclei / OpenVAS)"]
    Scanners --> Sanitize

    Sanitize --> Correlate["Correlate vs. asset-inventory.yaml & secops-ragd (RA-*)"]
    Daily --> Expiry["Query v_expiring_acceptances (30 / 14 / 7d)"]
    Expiry --> RiskDB["PostgreSQL Living Risk Register"]
    Correlate --> RiskDB
    Correlate --> Gate{"Severity / KEV / Control Failure?"}
    Gate -->|"Yes"| IRIS["Open DFIR-IRIS Case"]
    Gate -->|"No"| RiskDB
    Monthly --> Digest["Operator Digest + agent_audit_log Review"]
```

---

## 3. Operator Voice / Chat & Guardrail Workflow

```mermaid
sequenceDiagram
    participant Op as "Operator (Phone / MacBook)"
    participant Caddy as "Caddy HTTPS (:8444)"
    participant Agent as "secops-agent (:8300)"
    participant MCP as "secops-mcp (:8100)"
    participant RAG as "secops-ragd (:8200)"
    participant DB as "Postgres Risk DB"
    participant LLM as "Local LLM / Fallback"

    Op->>Caddy: "HTTPS Voice / Chat query"
    Caddy->>Agent: "Proxy /api/chat (or /v1/chat/completions)"
    Agent->>MCP: "get_risk_register + get_fleet_health"
    MCP->>DB: "Read live posture & audit"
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
    PVE["Proxmox VE Cluster (bighost / pve2 / pve3)"] -->|"Read-only PVEAuditor API token"| PVEExp["secops-pve-exporter (:9221)"]
    Core["secops-core Host"] -->|"Host /proc /sys /"| CoreExp["secops-node-exporter (:9100)"]
    Linux["Linux Targets (CentOS 7, Rocky 9, Ubuntu 22)"] -->|"node_exporter :9100"| Prom["Prometheus (:9090)"]
    Win["Windows 10 Target"] -->|"windows_exporter :9182"| Prom
    PVEExp --> Prom
    CoreExp --> Prom
    Prom --> Cmd["CyberFlight Command Center (Home)"]
    Prom --> PveDash["SysOps: Proxmox & Storage Dashboard"]
    Prom --> FleetDash["SysOps: Target Fleet Dashboard"]
```
