# CyberFlight Architecture — Autonomous SecOps & SysOps Lab

## Design Principles

1. **100% Local Enclave:** Telemetry, host software inventory, vector indexing, risk register storage, SLA ticketing, hypervisor metrics, and LLM inference stay inside the local network with zero mandatory cloud APIs.
2. **Zero-Trust Edge & Least-Privilege Boundaries:**
   - All browser consoles sit behind **Caddy (`cyberflight-caddy-gcpdns:2.10`)** wildcard Let's Encrypt HTTPS and **Authentik SSO** (Google OAuth + OIDC/Proxy auto-login). Internal/mutating APIs bind strictly to `127.0.0.1` or return `403` at the proxy edge.
   - The SecOps agent holds **zero SSH keys** and **no write access** to target VMs. Host inventory collectors (`:9101/snapshot.json`) are **pull-only** and firewall-locked (`INVENTORY_ALLOW_FROM` + `ufw`/`nftables` `guard.nft`) to the control plane.
   - Proxmox monitoring uses a dedicated read-only **`PVEAuditor`** API token (`metrics@pve!grafana`, `privsep=1`).
   - Least-privilege database roles (`grafana_ro` `SELECT`-only, `mcp_writer` `SELECT/INSERT`-only on append-only `agent_audit_log`), bearer-authenticated internal MCP/RAGD APIs, non-root `uid=1001` containers, `cap_drop: ALL`, `no-new-privileges`, and `DOCKER-USER` target isolation.
3. **Policy-Aware Risk Scoring:** `secops-ragd` (Qdrant) supplies as-built asset context, active Risk Acceptances (`RA-*`), and runbooks (`RB-*`) so the agent distinguishes *unaccepted* risks from *accepted/compensated* risks—and detects when compensating controls fail.
4. **Deterministic Fallback & Boot Resilience:** When the local LLM endpoint (e.g., `qwen4:35b` on Strata) is offline, the agent switches seamlessly to deterministic policy-engine scoring. On boot, `secops-iris-oidc-guard.service` verifies DFIR-IRIS OIDC discovery readiness and auto-restarts `iriswebapp_app` if Authentik started later.

## System Topology & Trust Boundaries

```mermaid
flowchart TB
    Op["Operator (Browser, Voice, Hermes Skill)"]

    subgraph Edge["Wildcard HTTPS & SSO Edge (*.lab.rpc-cyberflight.com)"]
        Caddy["Caddy 2.10 (Let's Encrypt DNS-01) — Blocks mutating /api/workflows/*"]
        Authentik["Authentik SSO (2025.6.4) + Google OAuth (auth.)"]
    end

    subgraph Core["secops-core (23 Hardened Docker Containers)"]
        Grafana["Grafana 11.4 (cmd.) — 6 Dashboards"]
        Graylog["Graylog 6.1 (logs.) + OpenSearch 2.17 + MongoDB 6"]
        IRIS["DFIR-IRIS v2.4.29 (iris.) — Cases & 3-Stage SLA Tasks"]
        IRISGuard["secops-iris-oidc-guard.service (Boot Self-Heal)"]
        Prom["Prometheus 3.1 + pve-exporter + node-exporter"]
        PG["PostgreSQL 16 (Schemas 01-07: Risks, Inventory, Tickets, Alerts, Audit)"]
        Qdrant["Qdrant + CyberFlight RAGD (bge-m3)"]
        MCP["cyberflight-mcp — Bearer Auth, Guardrails & Allowlist"]
        Agent["CyberFlight Agent (agent.) — Triage, Evaluator, Nuclei, Notifier"]
        Hermes["CyberFlight Hermes (hermes.) — Native OIDC + Scheduled Cron"]
    end

    subgraph Fleet["Monitored Fleet (10 Live Linux Hosts + Optional Win10)"]
        PVE["Proxmox Hypervisors (bighost, pve2, pve3) — PVEAuditor + :9100/:9101"]
        Infra["Infra & Storage (ms-01, cainfra02, fye01, secops-core) — :9100/:9101"]
        Targets["Lab Targets (CentOS 7, Rocky 9, Ubuntu 22, Win10) — :9100/:9101/:9182"]
    end

    Feeds["External Feeds: CISA KEV, NVD 2.0, FIRST EPSS, OSV.dev, Red Hat, Ubuntu USN, MSRC"]
    SMTP["SMTP Relay (Alert Digest & High/Critical Notifications)"]
    LLM["Local GPU Host — Strata (qwen4:35b) / Ollama (qwen3:4b + bge-m3)"]

    Op -->|"HTTPS"| Caddy
    Caddy --> Authentik
    Caddy -->|"OIDC/Proxy"| Grafana & Graylog & IRIS & Agent & Hermes & PVE
    IRISGuard -.->|"Boot OIDC check"| IRIS
    Hermes --> MCP
    Agent --> MCP
    Agent -.->|"Dual local /v1"| LLM
    Hermes -.->|"Dual local /v1"| LLM
    Qdrant -.->|"bge-m3 embeddings"| LLM
    Feeds -.->|"Sanitized RO ingest"| Agent
    Agent -->|"SMTP (logged in alert_notifications)"| SMTP
    Agent -->|"Pull :9101/snapshot.json (FW-locked)"| PVE & Infra & Targets
    Agent -.->|"Safe read-only Nuclei v3.3.10"| Targets
    MCP -->|"RO sanitized query (cyberflight_reader)"| Graylog
    MCP -->|"Policy search"| Qdrant
    MCP -->|"Risk/ticket/SLA upsert + audit (mcp_writer)"| PG
    MCP -->|"Deduplicated cases & 3 SLA tasks"| IRIS
    Grafana -->|"RO (grafana_ro)"| PG
    Grafana --> Prom
    Prom --> PVE & Infra & Targets
    PVE & Infra & Targets -->|"Outbound Syslog :5140 / GELF :12201"| Graylog
```

## Network Segmentation & Container Hardening

- **Docker Networks:** `frontend` (proxy/edge), `siem_internal` (`internal: true` isolating OpenSearch/MongoDB), `data_internal` (`internal: true` isolating Postgres/Qdrant), `authentik_internal` (`internal: true` isolating Authentik DB/Redis), and `egress`.
- **Host Firewall (`DOCKER-USER` + `ufw`):** Target hosts may only reach Graylog ingest ports (`5044/tcp`, `5140/tcp+udp`, `12201/tcp+udp`) on `secops-core`; all other target-to-container paths are `DROP`ped.
- **Container Hardening:** `cyberflight-{mcp,ragd,agent,hermes}` run as non-root `uid=1001:1001`; all core Compose services enforce `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, and explicit memory/CPU/PID limits.

## Component Inventory

| Layer | Component | Purpose | Typical RAM |
|---|---|---|---:|
| SSO & Edge | Caddy `2.10` (`googleclouddns`) + Authentik `2025.6.4` | Wildcard Let's Encrypt HTTPS, Google OAuth, OIDC/Proxy SSO across 7 subdomains | ~950 MiB |
| Command Center | Grafana `11.4` (`cmd.`) | CyberFlight landing page + 6 SecOps/SysOps dashboards (incl. `host-inventory`) | ~180 MiB |
| Log SIEM | Graylog `6.1` (`logs.`) + OpenSearch `2.17` + MongoDB `6` | Syslog (`5140`), Beats (`5044`), GELF (`12201`) ingestion & retention (`max 4 indices`) | ~3.5–4.5 GiB |
| Metrics | Prometheus `3.1` + `pve-exporter` + `node-exporter` | Proxmox nodes/VMs/storage pools + core host + fleet telemetry | ~300 MiB |
| Host Inventory | `cyberflight-inventory.py` (`:9101/snapshot.json`) | Pull-only processes, listening ports & exact package versions (10 live Linux hosts) | <25 MiB/host |
| Living Risk & Ops DB | PostgreSQL `16` (`postgres/01`–`07_*.sql`) | Risks, history, CVEs, telemetry health, Nuclei scans, digests, host inventory, SLA tickets, alerts, append-only `agent_audit_log` | ~180 MiB |
| SOC Ticketing | DFIR-IRIS `v2.4.29` (`iris.`) + `secops-iris-oidc-guard` | Deduplicated cases (`vulnerable:vulnerable-service`), 3 SLA tasks/ticket, IOCs, boot OIDC self-heal | ~1.5–2.0 GiB |
| Policy RAG | **CyberFlight RAGD** + Qdrant | `bge-m3` dense + keyword hybrid search (auto-fallback) over `RA-*` / `RB-*` docs | ~250 MiB |
| Agent & Scanners | **CyberFlight Agent** (`agent.`), `cyberflight-hermes` (`hermes.`), `cyberflight-mcp`, Nuclei `v3.3.10` | Headless Hermes cron runtime, autonomous triage, CVE evaluator, SMTP notifier, read-only scanner, voice UI, guardrailed MCP gateway | ~550 MiB |
| Hypervisor Monitoring | Proxmox VE `metrics@pve!grafana` | Read-only `PVEAuditor` token (`privsep=1`) for nodes, VMs, and storage pools | N/A |

## Sanitization & Secrets Model

- Committed configs use RFC 5737 placeholders (`192.0.2.10`, `192.0.2.200`) and example emails (`secops@example.com`).
- Live credentials, tokens, SMTP settings, and target/inventory host lists live exclusively in gitignored `0600` `.env`, `authentik/.env`, `prometheus/targets.local.json`, `prometheus/pve-targets.local.json`, and `prometheus/inventory-hosts.local.json`.
- `scripts/render-live-urls.sh` populates live console links strictly on the deployed copy.
