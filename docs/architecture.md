# CyberFlight Architecture — Autonomous SecOps & SysOps Lab

## Design Principles

1. **100% Local Enclave:** Telemetry, vector indexing, risk register storage, ticketing, hypervisor metrics, and LLM inference stay inside the local network with zero mandatory cloud APIs.
2. **Least-Privilege Boundaries:**
   - The SecOps agent holds **zero SSH keys** and **no write access** to target VMs.
   - Proxmox monitoring uses a dedicated read-only **`PVEAuditor`** API token (`metrics@pve!grafana` scoped to `/`).
3. **Policy-Aware Risk Scoring:** `secops-ragd` (Qdrant) supplies as-built asset context, active Risk Acceptances (`RA-*`), and runbooks (`RB-*`) so the agent distinguishes *unaccepted* risks from *accepted/compensated* risks—and detects when compensating controls fail.
4. **Deterministic Fallback:** When the local LLM endpoint (e.g., `Qwen4:35b` on Strata) is offline, the agent switches seamlessly to deterministic policy-engine scoring so risk updates and ticketing continue uninterrupted.

## System Topology & Trust Boundaries

```mermaid
flowchart TB
    Op["Operator Phone / MacBook (Browser, Voice, Hermes Skill)"]

    subgraph Core["secops-core (Docker Compose Host)"]
        Grafana["Grafana 11.4 (:3000) — CyberFlight Command Center"]
        Graylog["Graylog 6.1 (:9000) + OpenSearch 2.17 + MongoDB 6"]
        IRIS["DFIR-IRIS v2.4.29 (:8443)"]
        Prom["Prometheus 3.1 (:9090)"]
        PVEExp["pve-exporter (:9221)"]
        NodeExp["node-exporter (:9100)"]
        PG["PostgreSQL 16 (Living Risk Register + Audit Log)"]
        Qdrant["Qdrant + CyberFlight RAGD (:8200, bge-m3)"]
        MCP["cyberflight-mcp (:8100) — Guardrails & Allowlist"]
        Agent["CyberFlight Agent (:8300) — Triage + Voice + /v1"]
        Hermes["CyberFlight Agent — Hermes Runtime (:9119 / :8642)"]
        Caddy["Caddy HTTPS (:8444) — / & /hermes/"]
    end

    subgraph Infra["Proxmox VE Cluster & Target Fleet"]
        PVE["Proxmox VE API (:8006) — PVEAuditor RO Token"]
        Targets["Targets: CentOS 7 (EOL) · Rocky 9 (Tomcat) · Ubuntu 22 (PHP 7.4) · Win10 (Sysmon)"]
    end

    LLM["Local GPU Host — Strata (qwen4:35b) / Ollama (qwen3:4b + bge-m3)"]

    Op -->|"View dashboards / launch consoles"| Grafana
    Op -->|"HTTPS Voice / Chat"| Caddy --> Agent
    Op -->|"HTTPS /hermes/"| Caddy --> Hermes
    Hermes --> MCP
    Agent --> MCP
    Agent -.->|"Dual local /v1"| LLM
    Hermes -.->|"Dual local /v1"| LLM
    Qdrant -.->|"bge-m3 embeddings"| LLM
    MCP -->|"RO sanitized query"| Graylog
    MCP -->|"Policy search"| Qdrant
    MCP -->|"Risk upsert + audit"| PG
    MCP -->|"Case creation"| IRIS
    Grafana --> PG
    Grafana --> Prom
    Prom --> PVEExp -->|"RO API"| PVE
    Prom --> NodeExp
    Prom -->|"node_exporter / windows_exporter"| Targets
    Targets -->|"Outbound Syslog :5140 / GELF :12201"| Graylog
```

## Component Inventory

| Layer | Component | Purpose | Typical RAM |
|---|---|---|---:|
| Command Center | Grafana 11.4 (`:3000`) | CyberFlight landing page + 4 SecOps/SysOps dashboards | ~180 MiB |
| Log SIEM | Graylog 6.1 + OpenSearch 2.17 + MongoDB 6 | Syslog (`5140`), Beats (`5044`), GELF (`12201`) ingestion & search | ~3.5–4.5 GiB |
| Metrics | Prometheus 3.1 + `pve-exporter` + `node_exporter` | Proxmox nodes/VMs/storage pools + core host + target fleet | ~300 MiB |
| Living Risk Register | PostgreSQL 16 | Relational risk DB, history snapshots, alerts, `agent_audit_log` | ~150 MiB |
| SOC Ticketing | DFIR-IRIS `v2.4.29` (`:8443`) | Cases, alerts, IOCs, and asset links via REST API | ~1.5–2.0 GiB |
| Policy RAG | **CyberFlight RAGD** (`:8200`) + Qdrant | `bge-m3` dense + keyword hybrid search (auto-fallback hash) over `RA-*` / `RB-*` docs | ~250 MiB |
| Agent Runtime | **CyberFlight Agent** (`cyberflight-hermes` + `cyberflight-agent` + `cyberflight-mcp` + Caddy `:8444`) | Headless Hermes runtime (`/hermes/`), autonomous triage, voice console (`/`), guardrailed MCP gateway | ~500 MiB |
| Hypervisor Monitoring | Proxmox VE `metrics@pve!grafana` | Read-only `PVEAuditor` token for nodes, VMs, and storage pools | N/A |

## Sanitization & Secrets Model

- Committed configs use RFC 5737 placeholders (`192.0.2.10`, `192.0.2.200`).
- Live credentials, tokens, and target IPs live exclusively in gitignored `0600` `.env`, `prometheus/targets.local.json`, and `prometheus/pve-targets.local.json`.
- `scripts/render-live-urls.sh` populates live console links strictly on the deployed copy.
