-- Extended Autonomous SecOps Automations Schema
-- Covers: non-destructive vuln scan findings, daily telemetry freshness, monthly posture digests

CREATE TABLE IF NOT EXISTS vuln_scan_findings (
    id              BIGSERIAL PRIMARY KEY,
    asset_hostname  TEXT NOT NULL REFERENCES assets(hostname) ON DELETE CASCADE,
    scanner         TEXT NOT NULL DEFAULT 'nuclei+safe-probe',
    template_id     TEXT NOT NULL,
    target_endpoint TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('Info', 'Low', 'Medium', 'High', 'Critical')),
    title           TEXT NOT NULL,
    policy_ref      TEXT DEFAULT '',
    risk_posture    TEXT NOT NULL CHECK (risk_posture IN ('unaccepted', 'accepted_compensated', 'escalated', 'informational')),
    evidence        TEXT DEFAULT '',
    remediation     TEXT DEFAULT '',
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_hostname, template_id, target_endpoint)
);

CREATE TABLE IF NOT EXISTS telemetry_health (
    asset_hostname        TEXT PRIMARY KEY REFERENCES assets(hostname) ON DELETE CASCADE,
    prometheus_status     TEXT NOT NULL DEFAULT 'UNKNOWN',
    graylog_msg_count_24h INTEGER NOT NULL DEFAULT 0,
    last_log_timestamp    TIMESTAMPTZ,
    status                TEXT NOT NULL CHECK (status IN ('healthy', 'silent_shipper', 'host_down', 'degraded')),
    notes                 TEXT DEFAULT '',
    checked_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS digest_reports (
    id                    BIGSERIAL PRIMARY KEY,
    period_label          TEXT NOT NULL UNIQUE,
    generated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    open_risks            INTEGER NOT NULL DEFAULT 0,
    open_critical         INTEGER NOT NULL DEFAULT 0,
    open_high             INTEGER NOT NULL DEFAULT 0,
    accepted_risks        INTEGER NOT NULL DEFAULT 0,
    avg_inherent_score    NUMERIC(4,1),
    avg_residual_score    NUMERIC(4,1),
    iris_open_cases       INTEGER NOT NULL DEFAULT 0,
    iris_closed_cases     INTEGER NOT NULL DEFAULT 0,
    total_cves            INTEGER NOT NULL DEFAULT 0,
    kev_matches           INTEGER NOT NULL DEFAULT 0,
    vuln_findings_count   INTEGER NOT NULL DEFAULT 0,
    audit_total_calls     INTEGER NOT NULL DEFAULT 0,
    audit_sanitized_calls INTEGER NOT NULL DEFAULT 0,
    audit_blocked_calls   INTEGER NOT NULL DEFAULT 0,
    executive_summary     TEXT DEFAULT '',
    report_markdown       TEXT DEFAULT ''
);

DROP VIEW IF EXISTS v_workflow_summary;
CREATE VIEW v_workflow_summary AS
SELECT
    (SELECT COUNT(*) FROM cve_findings) AS total_cves,
    (SELECT COUNT(*) FROM cve_findings WHERE in_cisa_kev) AS kev_matches,
    (SELECT COUNT(*) FROM cve_findings WHERE risk_posture = 'unaccepted') AS unaccepted_cves,
    (SELECT COUNT(*) FROM cve_findings WHERE risk_posture = 'accepted_compensated') AS compensated_cves,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'cve_kev_sweep') AS last_cve_sweep,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'infra_posture_review') AS last_infra_review,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'acceptance_expiry_check') AS last_expiry_check,
    (SELECT COUNT(*) FROM cve_findings WHERE cvss_score IS NOT NULL) AS enriched_cves,
    (SELECT COUNT(*) FROM vuln_scan_findings) AS vuln_findings_total,
    (SELECT COUNT(*) FROM vuln_scan_findings WHERE severity IN ('High', 'Critical')) AS vuln_findings_high_crit,
    (SELECT COUNT(*) FROM telemetry_health WHERE status = 'silent_shipper') AS silent_telemetry_hosts,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'telemetry_freshness_check') AS last_telemetry_check,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'vuln_scan_sweep') AS last_vuln_scan,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'monthly_posture_digest') AS last_monthly_digest;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        GRANT SELECT ON TABLE vuln_scan_findings, telemetry_health, digest_reports, v_workflow_summary TO grafana_ro;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_writer') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE vuln_scan_findings, telemetry_health, digest_reports TO mcp_writer;
        GRANT SELECT ON TABLE v_workflow_summary TO mcp_writer;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mcp_writer;
    END IF;
END $$;
