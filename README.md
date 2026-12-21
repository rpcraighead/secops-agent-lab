# CyberFlight SecOps & SysOps Lab (`secops-agent-lab`)

A **100% local, hardened, CyberFlight-branded autonomous SecOps & SysOps command center** built around Authentik SSO, wildcard HTTPS, Grafana, Graylog, Prometheus, Proxmox monitoring, pull-based fleet inventory, DFIR-IRIS SLA ticketing, and a guardrailed AI triage agent:

- **Wildcard HTTPS & Authentik SSO (`*.lab.rpc-cyberflight.com`):** Caddy (`cyberflight-caddy-gcpdns:2.10`, Let's Encrypt DNS-01) + Authentik SSO (Google OAuth + OIDC/Proxy auto-login) across `auth.`, `cmd.`, `logs.`, `iris.`, `agent.`, `hermes.`, and `pve.`. Internal control-plane ports bind to `127.0.0.1` in hardened mode.
- **CyberFlight Grafana Command Center (`cmd.lab.rpc-cyberflight.com`):** Default landing page linking all 6 SecOps/SysOps dashboards, Graylog, DFIR-IRIS, Proxmox VE, the Voice Console, and Hermes.
- **Graylog 6.1 + OpenSearch 2.17:** Centralized Linux (`rsyslog`) and Windows (`Sysmon` + GELF) log ingestion restricted to target/fleet ingest ports via `DOCKER-USER`.
- **Proxmox VE Cluster & Storage Monitoring:** Read-only **`PVEAuditor`** API token (`privsep=1`) scraped by `prometheus-pve-exporter` across hypervisors, VMs, and storage pools.
- **Pull-Based Host Process & Software-Version Inventory:** Lightweight collectors (`targets/linux/cyberflight-inventory.py`, `:9101/snapshot.json` firewall-locked via `INVENTORY_ALLOW_FROM` + `ufw`/`nftables`) capturing running processes, listening ports, and exact installed packages across hypervisors, infra/storage hosts, and lab targets.
- **Contextual CVE Evaluation, DFIR-IRIS Ticketing/SLAs & SMTP Alerting:** `cve_evaluator.py` + `notifier.py` (`postgres/07_ticketing_sla_schema.sql`) enrich 5-feed advisories (`CISA KEV`, `OSV.dev`, `RedHat`, `Ubuntu USN`, `MSRC`) with **NVD CVE 2.0 CVSS**, **FIRST.org EPSS**, and active Risk Acceptances (`RA-*`) to create deduplicated **DFIR-IRIS (`v2.4.29`)** cases (`vulnerable:vulnerable-service`) with **3 structured SLA tasks per ticket** and standard SecOps SLAs (`Critical 24h/72h`, `High 3d/14d`, `Medium 7d/30d`, `Low 14d/90d`).
- **Autonomous Workflow Suite:** `15m` inventory sync, `1h` SLA compliance & IRIS state sync, `6h` multi-feed CVE/KEV sweep + auto-ticketing, `12h` infra banner review, `24h` telemetry freshness & acceptance expiry, `7d` non-destructive **Nuclei (`v3.3.10`)** + RFC 1918 allowlisted scanner, `30d` executive risk & guardrail digest, plus native **CyberFlight Hermes** cron jobs (`daily-secops-briefing`, `weekly-vuln-posture-review`, `monthly-exec-digest-review`).
- **CyberFlight RAGD (Qdrant + `bge-m3`):** Hybrid semantic + keyword policy/runbook RAG (auto-falls back to local hash/keyword mode if the embedding host is offline).
- **Guardrailed `cyberflight-mcp` Gateway:** Bearer-authenticated internal API, read-only telemetry queries, policy-checked risk-register writes, DFIR-IRIS case/task creation, prompt-injection sanitization, URL allowlisting, and append-only `agent_audit_log`.
- **Hardening & Reboot Resilience:** `23` Docker containers, non-root `uid=1001`, `cap_drop: ALL`, `no-new-privileges`, segmented internal networks (`siem_internal`, `data_internal`, `authentik_internal`), least-privilege Postgres (`grafana_ro`/`mcp_writer`), and **`secops-iris-oidc-guard.service`** (self-heals IRIS OIDC discovery on boot).

> **Sanitization notice:** Committed files use RFC 5737 placeholders (`192.0.2.x`) and example addresses (`secops@example.com`). Real lab IPs, credentials, and API tokens stay strictly in gitignored `0600` `.env` and `prometheus/*.local.json`.

---

## CyberFlight Grafana Dashboard Suite

| Dashboard | UID | Focus |
|---|---|---|
| **CyberFlight — SecOps & SysOps Command Center** *(Home)* | `cyberflight-command-center` | Launchpad cards, live SecOps & SysOps KPI strips, top risks, storage pool bars, audit trail |
| **CyberFlight SecOps — Living Risk Register** | `living-risk-register` | Inherent vs. residual risk table w/ DFIR-IRIS & Graylog drill-down links, trends, expiry tracker |
| **CyberFlight SecOps — Alerts, Triage & Guardrails** | `secops-operations` | 5×5 risk matrix, guardrail breakdown, prompt-injection audit log, CVE findings, telemetry freshness, Nuclei scan findings, monthly digests, **CVE Remediation Tickets & SLA Tracker**, and **Email Alert Notification Log** |
| **CyberFlight SecOps & SysOps — Host Processes & Software Inventory** | `host-inventory` | Live fleet running processes, listening ports, installed package versions, and exact package-to-CVE correlation (`?var-host=<hostname>`) |
| **CyberFlight SysOps — Proxmox Cluster & Storage** | `sysops-proxmox-storage` | Nodes online, storage pool % & GiB used/total, node CPU/RAM, guest VM resource table |
| **CyberFlight SysOps — Target Fleet & Core Host** | `fleet-telemetry` | Target fleet + `secops-core` up/down, CPU %, RAM %, Root/`C:` disk %, network throughput |

---

## Quick Start

```bash
# 1. Prepare Ubuntu 24.04 host (Docker, 2 GiB swap, vm.max_map_count=262144)
sudo bash scripts/bootstrap-core.sh

# 2. Configure local secrets, target fleet, inventory hosts, and Proxmox read-only token (never committed)
cp .env.example .env && chmod 600 .env
cp prometheus/targets.example.json prometheus/targets.local.json
cp prometheus/pve-targets.example.json prometheus/pve-targets.local.json
cp prometheus/inventory-hosts.example.json prometheus/inventory-hosts.local.json
# Render live console URLs onto the deployed copy only:
bash scripts/render-live-urls.sh

# 3. Start core stack & configure Graylog inputs
make up
make bootstrap-graylog

# 4. Deploy DFIR-IRIS v2.4.29 and attach its API key to .env
make deploy-iris

# 5. Deploy pull-only inventory agent on a Linux host (firewall-locked to core host)
sudo bash targets/linux/install-inventory-agent.sh <CORE_HOST_IP> '' inventory-only
```

## Service Endpoints & Internal Ports

In hardened SSO mode, external browser access uses wildcard HTTPS (`https://*.lab.rpc-cyberflight.com`) behind **Caddy + Authentik SSO**; legacy/internal ports bind strictly to `127.0.0.1`.

| Service | SSO URL (Hardened Mode) | Internal / Loopback Port | Purpose |
|---|---|---:|---|
| Authentik SSO Portal | `https://auth.lab.rpc-cyberflight.com` | `127.0.0.1:9001` | Google OAuth, OIDC & Proxy SSO |
| Grafana (CyberFlight Home) | `https://cmd.lab.rpc-cyberflight.com` | `127.0.0.1:3000` | Landing page + 6 SecOps/SysOps dashboards |
| Graylog | `https://logs.lab.rpc-cyberflight.com` | `127.0.0.1:9000` | Log search (`5140`/`5044`/`12201` ingest restricted via `DOCKER-USER`) |
| DFIR-IRIS | `https://iris.lab.rpc-cyberflight.com` | `127.0.0.1:8443` | SOC alert, case & SLA task management |
| CyberFlight Agent Voice Console | `https://agent.lab.rpc-cyberflight.com` | `127.0.0.1:8300` | Push-to-talk voice & chat UI, read-only JSON/digest endpoints |
| CyberFlight Hermes Runtime | `https://hermes.lab.rpc-cyberflight.com` | `9119` / `8642` (internal) | Dedicated headless Hermes dashboard & cron skill runtime |
| Proxmox VE Console | `https://pve.lab.rpc-cyberflight.com` | Hypervisor `:8006` | Cluster management behind Authentik OIDC |
| Prometheus | Internal only | `127.0.0.1:9090` | Cluster, storage, core host & fleet metrics |
| `cyberflight-mcp` | Internal only | `127.0.0.1:8100` | Bearer-authenticated guardrailed MCP/REST tool server |
| **CyberFlight RAGD** | Internal only | `127.0.0.1:8200` | Qdrant + `bge-m3` policy & runbook hybrid search |

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — CyberFlight topology diagram, SSO edge, pull inventory, SLA ticketing, and trust boundaries
- [`docs/workflows.md`](docs/workflows.md) — Mermaid diagrams for real-time triage, scheduled jobs (`15m`–`30d`), inventory→CVE→IRIS SLA ticketing, voice console, and SysOps telemetry
- [`docs/risk-methodology.md`](docs/risk-methodology.md) — 5×5 scoring, inherent vs. residual risk, and compensating controls
- [`docs/guardrails.md`](docs/guardrails.md) — Prompt-injection sanitization, allowlists, and audit trail
- [`docs/demo-playbook.md`](docs/demo-playbook.md) — End-to-end live demo script & trigger commands
- [`docs/roadmap.md`](docs/roadmap.md) — Live implementation status & recurring SecOps job schedule
- [`docs/HARDENING_LOG.md`](docs/HARDENING_LOG.md) — Hardening, Authentik SSO cutover, reboot resilience, and deployment verification log

## License

MIT — see [`LICENSE`](LICENSE).
