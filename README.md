# secops-agent-lab

A **100% local, self-hosted autonomous SecOps agent lab** with:

- **Graylog + OpenSearch** for centralized Linux (`rsyslog`) and Windows (`Sysmon` + GELF) log ingestion.
- **Prometheus + Grafana** with an auto-provisioned **Living Risk Register** dashboard backed by PostgreSQL.
- **DFIR-IRIS (`v2.4.29`)** for open-source SOC case management, alerts, and IOC tracking.
- **Dedicated `secops-ragd` (Qdrant)** indexing as-built asset inventories, risk-acceptance records, and response runbooks.
- **Guardrailed `secops-mcp` Gateway** exposing read-only telemetry tools, policy-checked risk-register writes, DFIR-IRIS case creation, prompt-injection stripping, and an immutable `agent_audit_log`.
- **Autonomous `secops-agent` + HTTPS Mobile Voice Console** backed by a local OpenAI-compatible LLM (e.g., `Qwen4:35b` on Strata / vLLM / Ollama) with deterministic policy-engine fallback so demos never break when the GPU host is offline.
- **Mixed Legacy & Compensated-Risk Target Fleet** (EOL OSes vs. modern OSes retaining legacy components under documented compensating controls).

> **Sanitization notice:** All committed configuration files use RFC 5737 placeholder addresses (`192.0.2.x`). Real lab IPs, credentials, and API keys live exclusively in a gitignored `.env` (`chmod 600`) and `prometheus/targets.local.json`.

---

## Architecture

```text
  Phone / MacBook (HTTPS :8444 Voice + Chat Console / Hermes Skill)
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    secops-core (Docker Compose Host)                    │
│                                                                         │
│  ┌──────────────────┐   ┌──────────────────┐   ┌─────────────────────┐  │
│  │  secops-agent    │──►│   secops-mcp     │──►│   Graylog (RO)      │  │
│  │  • Triage loop   │   │  • Allowlist     │   │   + OpenSearch      │  │
│  │  • Voice Web UI  │   │  • Prompt-inj    │   ├─────────────────────┤  │
│  │  • /v1/chat API  │   │    sanitizer     │   │   Postgres Risk DB  │  │
│  └────────┬─────────┘   │  • Audit logger  │   │   ◄── Grafana :3000 │  │
│           │             └────────┬─────────┘   ├─────────────────────┤  │
│           ▼                      │             │   DFIR-IRIS :8443   │  │
│  Local LLM (/v1)                 └────────────►│   Prometheus :9090  │  │
│  (Qwen4:35b on Strata                          └─────────────────────┘  │
│   or deterministic fallback)                                            │
│                                 secops-ragd (:8200) ── Qdrant           │
│                                 (As-built docs & Risk Acceptances)      │
└─────────────────────────────────────────────────────────────────────────┘
                               ▲
               Syslog (:5140) / GELF (:12201) / Metrics (:9100, :9182)
                               │
┌─────────────────────────────────────────────────────────────────────────┐
│                     Isolated Lab Target Fleet                           │
│  • lab-legacy-centos7  (EOL OS — unaccepted risk)                       │
│  • lab-legacy-win10    (EOL OS + Sysmon — unaccepted high-impact risk)  │
│  • lab-app-rocky9      (Modern OS + legacy Java 8/Tomcat — ACCEPTED     │
│                         risk w/ compensating controls, RA-2026-001)       │
│  • lab-db-ubuntu22     (Modern OS + legacy PHP 7.4 — ACCEPTED risk      │
│                         expiring in 14 days, RA-2026-002)               │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

```bash
# 1. Prepare Ubuntu 24.04 host (Docker, 2 GiB swap, vm.max_map_count=262144)
sudo bash scripts/bootstrap-core.sh

# 2. Configure local secrets and target IPs (never committed)
cp .env.example .env && chmod 600 .env
cp prometheus/targets.example.json prometheus/targets.local.json
# Edit .env and prometheus/targets.local.json with your lab values

# 3. Start core stack & configure Graylog inputs
make up
make bootstrap-graylog

# 4. Deploy DFIR-IRIS v2.4.29 (port 8443) and attach its API key to .env
make deploy-iris

# 5. Instrument target VMs (see targets/linux/ and targets/windows/)
# 6. Open Grafana, Graylog, DFIR-IRIS, and the Voice Console
```

## Service Ports

| Service | Port | Purpose |
|---|---|---|
| Grafana | `http://<host>:3000` | Living Risk Register & Fleet Telemetry dashboards |
| Graylog | `http://<host>:9000` | Log search, Syslog (`5140`), Beats (`5044`), GELF (`12201`) |
| DFIR-IRIS | `https://<host>:8443` | SOC alert & case management |
| SecOps Console (HTTPS) | `https://<host>:8444` | Mobile-friendly push-to-talk voice & chat UI |
| Prometheus | `http://<host>:9090` | Host metrics scraping |
| `secops-mcp` | `http://<host>:8100` | Guardrailed MCP/REST tool server |
| `secops-ragd` | `http://<host>:8200` | Qdrant-backed policy & runbook search |
| `secops-agent` | `http://<host>:8300` | Autonomous triage loop & OpenAI-compatible `/v1` API |

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — Data flows, trust boundaries, and component sizing
- [`docs/risk-methodology.md`](docs/risk-methodology.md) — 5×5 scoring, inherent vs. residual risk, and compensating controls
- [`docs/guardrails.md`](docs/guardrails.md) — Prompt-injection sanitization, allowlists, and audit trail
- [`docs/demo-playbook.md`](docs/demo-playbook.md) — End-to-end live demo script & trigger commands
- [`docs/roadmap.md`](docs/roadmap.md) — Planned CVE ingestion, recurring infra reviews, and scheduled vulnerability scanning workflow

## License

MIT — see [`LICENSE`](LICENSE).
