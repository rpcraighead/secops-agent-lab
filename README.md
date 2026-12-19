# CyberFlight SecOps & SysOps Lab (`secops-agent-lab`)

A **100% local, CyberFlight-branded autonomous SecOps & SysOps command center** built around Grafana, Graylog, Prometheus, Proxmox monitoring, DFIR-IRIS, and a guardrailed AI triage agent:

- **CyberFlight Grafana Command Center (`:3000`):** Default landing page linking every SecOps view, SysOps Proxmox/storage view, Graylog, DFIR-IRIS, Proxmox VE console, Prometheus, and the HTTPS Voice Console.
- **Graylog 6.1 + OpenSearch 2.17:** Centralized Linux (`rsyslog`) and Windows (`Sysmon` + GELF) log ingestion.
- **Proxmox VE Cluster & Storage Monitoring:** Read-only **`PVEAuditor`** API token scraped by `prometheus-pve-exporter` across nodes, VMs, and storage pools.
- **DFIR-IRIS (`v2.4.29`):** Open-source SOC case management, alerts, and IOC tracking.
- **CyberFlight RAGD (Qdrant + `bge-m3`):** Hybrid semantic + keyword policy/runbook RAG (auto-falls back to local hash vectors if the embedding host is offline).
- **Guardrailed `cyberflight-mcp` Gateway:** Read-only telemetry queries, policy-checked risk-register writes, DFIR-IRIS case creation, prompt-injection sanitization, and immutable `agent_audit_log`.
- **CyberFlight Agent (`cyberflight-agent` + `cyberflight-hermes`):** Autonomous triage + mobile HTTPS Voice Console (`:8444`) alongside a dedicated headless Hermes Agent runtime (`:8444/hermes/`), routed to local `qwen4:35b` on Strata → local `qwen3:4b` on Ollama → deterministic policy fallback.

> **Sanitization notice:** Committed files use RFC 5737 placeholders (`192.0.2.x`). Real lab IPs, credentials, and API tokens stay strictly in gitignored `0600` `.env` and `prometheus/*.local.json`.

---

## CyberFlight Grafana Dashboard Suite

| Dashboard | UID | Focus |
|---|---|---|
| **CyberFlight — SecOps & SysOps Command Center** *(Home)* | `cyberflight-command-center` | Launchpad cards, live SecOps & SysOps KPI strips, top risks, storage pool bars, audit trail |
| **CyberFlight SecOps — Living Risk Register** | `living-risk-register` | Inherent vs. residual risk table w/ DFIR-IRIS & Graylog drill-down links, trends, expiry tracker |
| **CyberFlight SecOps — Alerts, Triage & Guardrails** | `secops-operations` | 5×5 risk matrix, guardrail decision breakdown, prompt-injection audit log, recent alerts |
| **CyberFlight SysOps — Proxmox Cluster & Storage** | `sysops-proxmox-storage` | Nodes online, storage pool % & GiB used/total, node CPU/RAM, guest VM resource table |
| **CyberFlight SysOps — Target Fleet & Core Host** | `fleet-telemetry` | Target fleet + `secops-core` up/down, CPU %, RAM %, Root/`C:` disk %, network throughput |

---

## Quick Start

```bash
# 1. Prepare Ubuntu 24.04 host (Docker, 2 GiB swap, vm.max_map_count=262144)
sudo bash scripts/bootstrap-core.sh

# 2. Configure local secrets, target fleet, and Proxmox read-only token (never committed)
cp .env.example .env && chmod 600 .env
cp prometheus/targets.example.json prometheus/targets.local.json
cp prometheus/pve-targets.example.json prometheus/pve-targets.local.json
# Render live console URLs onto the deployed copy only:
bash scripts/render-live-urls.sh

# 3. Start core stack & configure Graylog inputs
make up
make bootstrap-graylog

# 4. Deploy DFIR-IRIS v2.4.29 (port 8443) and attach its API key to .env
make deploy-iris
```

## Service Ports

| Service | Port | Purpose |
|---|---|---|
| Grafana (CyberFlight Home) | `http://<host>:3000` | Landing page + SecOps & SysOps dashboards |
| Graylog | `http://<host>:9000` | Log search, Syslog (`5140`), Beats (`5044`), GELF (`12201`) |
| DFIR-IRIS | `https://<host>:8443` | SOC alert & case management |
| CyberFlight Agent Voice Console (HTTPS) | `https://<host>:8444` | Mobile push-to-talk voice & chat UI |
| CyberFlight Agent Hermes Runtime (HTTPS) | `https://<host>:8444/hermes/` | Dedicated headless Hermes dashboard & skill runtime |
| Prometheus | `http://<host>:9090` | Cluster, storage, core host & fleet metrics |
| `cyberflight-mcp` | `http://<host>:8100` | Guardrailed MCP/REST tool server |
| **CyberFlight RAGD** | `http://<host>:8200` | Qdrant + `bge-m3` policy & runbook hybrid search |
| `cyberflight-agent` | `http://<host>:8300` | Autonomous triage loop & OpenAI-compatible `/v1` API |

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — CyberFlight topology diagram, Proxmox monitoring, and trust boundaries
- [`docs/workflows.md`](docs/workflows.md) — Mermaid diagrams for real-time triage, scheduled CVE/scan workflows, voice console, and SysOps telemetry
- [`docs/risk-methodology.md`](docs/risk-methodology.md) — 5×5 scoring, inherent vs. residual risk, and compensating controls
- [`docs/guardrails.md`](docs/guardrails.md) — Prompt-injection sanitization, allowlists, and audit trail
- [`docs/demo-playbook.md`](docs/demo-playbook.md) — End-to-end live demo script & trigger commands
- [`docs/roadmap.md`](docs/roadmap.md) — Planned CVE ingestion, recurring infra reviews, and scheduled vulnerability scanning workflow

## License

MIT — see [`LICENSE`](LICENSE).
