# Roadmap — Autonomous SecOps Workflow & Scheduled Jobs

This note captures the planned recurring SecOps agent workflow to layer on top of the working lab stack (`secops-core`, Graylog, Prometheus, Grafana Living Risk Register, DFIR-IRIS, and `secops-ragd`).

## Implementation Status

- **Implemented (`services/secops-agent/{workflows.py,scanner.py,cve_evaluator.py,notifier.py}`, `services/secops-mcp/{app.py,iris_client.py,guardrails.py}`, `services/cyberflight-hermes/entrypoint.sh`, `postgres/05`–`07_*.sql`, `targets/`, `scripts/secops-iris-oidc-guard.*`):**
  - **Multi-Feed CVE/KEV Sweep & NVD Enrichment** (`every 6h` + `make cve-sweep`): **CISA KEV**, **OSV.dev**, **Red Hat Security Data API**, **Ubuntu Security Notices (USN)**, and **Microsoft MSRC** with **NVD CVE 2.0 API CVSS** enrichment, sanitized through `guardrails.py` and correlated against **CyberFlight RAGD** (`RA-2026-001` / `RA-2026-002`) in `cve_findings`.
  - **Pull-Based Host Process & Software-Version Inventory** (`every 15m` + `make inventory-sync`): `targets/linux/{cyberflight-inventory.py,install-inventory-agent.sh}` and `targets/windows/setup-win10-inventory.ps1` serving read-only `:9101/snapshot.json` firewall-locked to the control plane (`INVENTORY_ALLOW_FROM` + `ufw`/`nftables`). Stored in `postgres/06_host_inventory_schema.sql` and visualized on Grafana **`host-inventory`** across 10 live Linux hosts (hypervisors, storage/infra, control plane, lab targets).
  - **Contextual CVE Evaluation, DFIR-IRIS Ticketing/SLAs & SMTP Email Alerting** (`make evaluate-cves`, `make sla-check`, `make test-email`, `postgres/07_ticketing_sla_schema.sql`): enriches findings with **FIRST.org EPSS**, evaluates live listeners and active `RA-*` acceptances, creates deduplicated **DFIR-IRIS** cases (`vulnerable:vulnerable-service`) with **3 structured SLA tasks per ticket** and standard SecOps SLAs (`Critical 24h/72h`, `High 3d/14d`, `Medium 7d/30d`, `Low 14d/90d`), checks SLA compliance hourly, and logs SMTP alert delivery/digests in `alert_notifications`.
  - **Severity-gated escalation:** unaccepted CISA KEV matches on live (`UP`) hosts automatically escalate `RISK-KEV-*` entries in the Living Risk Register.
  - **Infrastructure & banner posture review** (`every 12h` + `make infra-review`): non-destructive TCP/SSH/HTTP GET banner cross-check against Prometheus health.
  - **Daily risk-acceptance expiry & telemetry freshness** (`every 24h` + `make telemetry-check`): tracks `RA-*` exceptions expiring within 30 days and Graylog vs. Prometheus host freshness (`telemetry_health`, flagging silent shippers as `RISK-TEL-*`).
  - **Weekly non-destructive vulnerability scan** (`every 7d` + `make vuln-scan`): curated read-only **Nuclei (`v3.3.10`)** templates + RFC 1918 allowlisted Python probes stored in `vuln_scan_findings` with unaccepted High/Critical escalation (`RISK-SCAN-*`).
  - **Monthly risk posture & guardrail audit digest** (`every 30d` + `make monthly-digest`): deterministic exact-metrics summary stored in `digest_reports` and downloadable as Markdown via `/api/digests/latest/markdown`.
  - **Native CyberFlight Hermes scheduled cron jobs:** `daily-secops-briefing`, `weekly-vuln-posture-review`, and `monthly-exec-digest-review` idempotently seeded on container start.
  - **Reboot resilience:** Proxmox `onboot: 1` on `secops-core` and lab VMs, upstream DNS fix (bypassing internal AD DNS `NXDOMAIN` for `*.lab.rpc-cyberflight.com`), and **`secops-iris-oidc-guard.service`** (live-reboot verified self-healing of IRIS OIDC discovery).
  - **Live Grafana dashboards:** `host-inventory` dashboard + `secops-operations` Panels 10–16 (CVE findings, telemetry freshness, Nuclei findings, monthly digests, CVE Remediation Tickets & SLA Tracker, Email Alert Notification Log).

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

## 2. Scheduled Recurring SecOps Jobs (Live Cadences)

| Cadence | Job | Make Target | Purpose |
|---|---|---|---|
| **Every 15m** | Pull-based host inventory sync | `make inventory-sync` | Pull processes, listening ports & exact package versions (`:9101/snapshot.json`) |
| **Every 1h** | SLA compliance & IRIS sync | `make sla-check` | Track acknowledge/remediation deadlines across `cve_tickets` & sync IRIS case states |
| **Every 6h** | CVE/KEV sweep + contextual ticketing | `make cve-sweep` / `make evaluate-cves` | Poll 5 feeds + NVD CVSS + FIRST EPSS, evaluate `RA-*`, open 3-task DFIR-IRIS cases & queue alerts |
| **Every 12h** | Infrastructure & banner posture review | `make infra-review` | Non-destructive TCP/SSH/HTTP banner drift check vs. Prometheus health |
| **Every 24h** | Expiry & telemetry freshness check | `make telemetry-check` | Track `v_expiring_acceptances` (30/14/7d) and Graylog vs. Prometheus host freshness |
| **Every 7d** | Non-destructive vulnerability scan | `make vuln-scan` | Curated read-only Nuclei (`v3.3.10`) templates + RFC 1918 allowlisted safe probes |
| **Every 30d** | Risk posture & audit digest | `make monthly-digest` | Generate exact-metrics executive summary + downloadable Markdown report |

## 3. Workflow Guardrails

- **Non-destructive scanning only:** Restrict automated scanners to read-only / safe checks within the isolated lab subnet.
- **Untrusted external data handling:** Route all CVE descriptions, advisory bodies, and scanner output through `guardrails.py` prompt-injection sanitization before prompting the LLM or writing to PostgreSQL/DFIR-IRIS.
- **Severity-gated ticketing:** Only auto-open DFIR-IRIS cases for active threats, KEV matches affecting live assets, or invalidated compensating controls; track lower-risk backlog and approaching expirations in Grafana.
- **Full auditability:** Record every scheduled job execution, tool invocation, and guardrail decision in `agent_audit_log`.
