# Architecture

## Design Goals

1. **100% Local Operation:** Telemetry, vector indexing, risk register storage, ticketing, and LLM inference stay on the local lab network with zero mandatory cloud APIs.
2. **Zero-Credential Target Boundary:** The SecOps agent holds **no SSH keys** and **no write access** to target VMs. All target visibility flows through centralized Graylog and Prometheus.
3. **Policy-Aware Risk Scoring:** Rather than treating every vulnerability identically, the agent retrieves documented risk acceptances and compensating controls from `secops-ragd` (Qdrant) to distinguish *unaccepted* risks from *accepted/compensated* risks—and detects when compensating controls are bypassed.
4. **Deterministic Fallback:** When the external local LLM endpoint (e.g., `Qwen4:35b` on Strata) is unreachable, the triage engine automatically falls back to deterministic policy-based scoring so risk updates and alerting stay continuous.

## Component Layout

| Layer | Component | Purpose | Approximate RAM |
|---|---|---|---:|
| Log SIEM | Graylog 6.1 + OpenSearch 2.17 + MongoDB 6 | Syslog (`5140`), Beats (`5044`), GELF (`12201`) ingestion & search | ~3.5–4.5 GiB |
| Metrics | Prometheus + `node_exporter` / `windows_exporter` | Host health & availability scraping | ~250 MiB |
| Living Risk Register | PostgreSQL 16 + Grafana 11 | Relational risk DB, history snapshots, and auto-provisioned dashboards | ~500 MiB |
| SOC Ticketing | DFIR-IRIS (`v2.4.29`) | Cases, alerts, IOCs, and asset links via REST API | ~1.5–2.0 GiB |
| Policy RAG | `secops-ragd` + Qdrant | As-built docs, risk acceptances, and response runbooks | ~250 MiB |
| Agent Boundary | `secops-mcp` + `secops-agent` + Caddy HTTPS | Guardrailed tool gateway, autonomous triage loop, mobile voice console | ~300 MiB |

## Trust Boundaries

```text
[Untrusted Target VMs] --outbound syslog/GELF/metrics--> [Graylog / Prometheus]
                                                                 │ (Read-only API)
                                                                 ▼
[Operator Phone/Laptop] --HTTPS :8444--> [secops-agent] --> [secops-mcp] --> [Postgres Risk DB]
                                              │                  │       └──► [DFIR-IRIS API]
                                              ▼                  ▼
                                       [Local LLM /v1]    [agent_audit_log]
```

Every log line pulled from Graylog is treated as **untrusted data** and passed through `guardrails.py` before reaching any prompt or database write.
