# Roadmap — Autonomous SecOps Workflow & Scheduled Jobs

This note captures the planned recurring SecOps agent workflow to layer on top of the working lab stack (`secops-core`, Graylog, Prometheus, Grafana Living Risk Register, DFIR-IRIS, and `secops-ragd`).

## Implementation Status

- **Implemented (`services/secops-agent/workflows.py` + `postgres/03_workflows_schema.sql`):**
  - Live **CISA KEV** + **OSV.dev** advisory sweep (`every 6h` + `make cve-sweep`), correlated against **CyberFlight RAGD** (`RA-2026-001` / `RA-2026-002`) and stored sanitized in `cve_findings`.
  - Non-destructive, target-scoped **infrastructure & banner posture review** (`every 12h` + `make infra-review`) cross-checking TCP/HTTP banners against Prometheus health.
  - Daily **risk-acceptance expiry governance check** (`every 24h`) tracking `RA-*` exceptions expiring within 30 days.
  - Live Grafana panels in `secops-operations` and one-click trigger buttons in the CyberFlight Agent Voice Console.
- **Next Phases (Planned):**
  - Add NVD CVE 2.0 API (CVSS enrichment), vendor feeds (Red Hat/Rocky errata, Ubuntu USN, MSRC), Trivy/OpenVAS scheduled safe scans, and monthly digest export.

## 1. Authoritative CVE & Threat-Intel Ingestion

Scheduled polling of authoritative vulnerability and advisory feeds:

- **CISA KEV** (Known Exploited Vulnerabilities catalog)
- **NVD CVE 2.0 API** (severity, CVSS, affected CPEs)
- **OSV.dev** (open-source package ecosystems)
- **OS & Vendor Advisories:** Red Hat / Rocky Linux errata, Ubuntu Security Notices (USN), and Microsoft Security Response Center (MSRC)

### Contextual Correlation Flow
1. Fetch new/updated advisories and sanitize all external text through `secops-mcp` guardrails.
2. Match affected products/versions against `policies/asset-inventory.yaml` and `secops-ragd` as-built documentation.
3. Check for active Risk Acceptances (`RA-*`) and compensating controls before assigning final risk posture.
4. Calculate contextual **Inherent vs. Residual** scores, upsert entries into the **Grafana Living Risk Register** (with `risk_history` snapshots), and open **DFIR-IRIS** cases when severity/exploitation thresholds are crossed (e.g., CISA KEV match or invalidated compensating control).

## 2. Scheduled Recurring SecOps Jobs

| Cadence | Job | Purpose |
|---|---|---|
| **Hourly / Daily** | Authoritative CVE & KEV sweep | Pull new CVEs/KEV entries, correlate against asset inventory, update register and alert on active exposure |
| **Daily** | Risk acceptance expiry check | Query `v_expiring_acceptances` and surface 30 / 14 / 7-day renewal or upgrade reminders without noisy SOC paging |
| **Daily** | Telemetry health check | Verify Graylog ingestion freshness across all targets and flag silent/missing hosts |
| **Weekly** | Infrastructure & posture review | Diff observed services, listening ports, and OS lifecycle status against as-built documentation to detect drift |
| **Weekly** | Non-destructive vulnerability scan | Run scoped, safe-mode scans (e.g., Trivy, Nuclei, or OpenVAS) against the isolated target subnet and ingest findings into the Living Risk Register |
| **Monthly** | Risk posture & audit digest | Summarize inherent vs. residual risk trends, open/closed DFIR-IRIS cases, and `agent_audit_log` guardrail activity |

## 3. Workflow Guardrails

- **Non-destructive scanning only:** Restrict automated scanners to read-only / safe checks within the isolated lab subnet.
- **Untrusted external data handling:** Route all CVE descriptions, advisory bodies, and scanner output through `guardrails.py` prompt-injection sanitization before prompting the LLM or writing to PostgreSQL/DFIR-IRIS.
- **Severity-gated ticketing:** Only auto-open DFIR-IRIS cases for active threats, KEV matches affecting live assets, or invalidated compensating controls; track lower-risk backlog and approaching expirations in Grafana.
- **Full auditability:** Record every scheduled job execution, tool invocation, and guardrail decision in `agent_audit_log`.
