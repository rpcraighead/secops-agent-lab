-- SecOps CVE Ticketing, SLA Tracking & Email Alert Notifications Schema

CREATE TABLE IF NOT EXISTS cve_tickets (
    cve_id               TEXT PRIMARY KEY,
    iris_case_id         TEXT NOT NULL DEFAULT '',
    iris_case_url        TEXT NOT NULL DEFAULT '',
    soc_id               TEXT NOT NULL DEFAULT '',
    raw_severity         TEXT NOT NULL CHECK (raw_severity IN ('Low', 'Medium', 'High', 'Critical')),
    effective_severity   TEXT NOT NULL CHECK (effective_severity IN ('Low', 'Medium', 'High', 'Critical')),
    cvss_score           NUMERIC(3,1),
    cvss_vector          TEXT NOT NULL DEFAULT '',
    cwe                  TEXT NOT NULL DEFAULT '',
    epss_score           NUMERIC(6,5),
    epss_percentile      NUMERIC(6,5),
    in_cisa_kev          BOOLEAN NOT NULL DEFAULT FALSE,
    impacted_hosts       TEXT NOT NULL DEFAULT '',
    impacted_host_count  INTEGER NOT NULL DEFAULT 0,
    running_exposure     BOOLEAN NOT NULL DEFAULT FALSE,
    listening_exposure   BOOLEAN NOT NULL DEFAULT FALSE,
    policy_refs          TEXT NOT NULL DEFAULT '',
    sla_triage_hours     INTEGER NOT NULL,
    sla_remediate_hours  INTEGER NOT NULL,
    opened_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    triage_due_at        TIMESTAMPTZ NOT NULL,
    remediate_due_at     TIMESTAMPTZ NOT NULL,
    sla_status           TEXT NOT NULL DEFAULT 'on_track'
                         CHECK (sla_status IN ('on_track', 'at_risk', 'triage_breached', 'remediate_breached', 'closed')),
    iris_state           TEXT NOT NULL DEFAULT 'Open',
    evaluation_summary   TEXT NOT NULL DEFAULT '',
    ticket_markdown      TEXT NOT NULL DEFAULT '',
    last_notified_at     TIMESTAMPTZ,
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alert_notifications (
    id              BIGSERIAL PRIMARY KEY,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    channel         TEXT NOT NULL DEFAULT 'email',
    recipient       TEXT NOT NULL,
    severity        TEXT NOT NULL,
    category        TEXT NOT NULL,
    subject         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('sent', 'queued_no_smtp_creds', 'failed', 'skipped')),
    related_cve_id  TEXT NOT NULL DEFAULT '',
    iris_case_id    TEXT NOT NULL DEFAULT '',
    detail          TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_cve_tickets_sla ON cve_tickets (sla_status, effective_severity);
CREATE INDEX IF NOT EXISTS idx_cve_tickets_iris ON cve_tickets (iris_case_id);
CREATE INDEX IF NOT EXISTS idx_alert_notifications_created ON alert_notifications (created_at DESC);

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
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'monthly_posture_digest') AS last_monthly_digest,
    (SELECT COUNT(*) FROM host_packages) AS total_tracked_packages,
    (SELECT COUNT(*) FROM host_processes) AS total_running_processes,
    (SELECT COUNT(*) FROM host_packages WHERE matched_cves > 0) AS vulnerable_packages,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'host_inventory_sync') AS last_inventory_sync,
    (SELECT COUNT(*) FROM cve_tickets WHERE sla_status <> 'closed') AS open_cve_tickets,
    (SELECT COUNT(*) FROM cve_tickets WHERE sla_status <> 'closed' AND effective_severity = 'Critical') AS critical_cve_tickets,
    (SELECT COUNT(*) FROM cve_tickets WHERE sla_status <> 'closed' AND effective_severity = 'High') AS high_cve_tickets,
    (SELECT COUNT(*) FROM cve_tickets WHERE sla_status IN ('triage_breached', 'remediate_breached')) AS sla_breached_tickets,
    (SELECT COUNT(*) FROM cve_tickets WHERE sla_status = 'at_risk') AS sla_at_risk_tickets,
    (SELECT COUNT(*) FROM alert_notifications WHERE status = 'sent' AND created_at >= NOW() - INTERVAL '30 days') AS emails_sent_30d,
    (SELECT COUNT(*) FROM alert_notifications WHERE status = 'queued_no_smtp_creds') AS emails_queued_no_creds,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'cve_evaluation_ticketing') AS last_cve_evaluation,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'sla_compliance_check') AS last_sla_check;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        GRANT SELECT ON TABLE cve_tickets, alert_notifications, v_workflow_summary TO grafana_ro;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_writer') THEN
        GRANT SELECT, INSERT, UPDATE ON TABLE cve_tickets TO mcp_writer;
        GRANT SELECT, INSERT ON TABLE alert_notifications TO mcp_writer;
        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE alert_notifications FROM mcp_writer, PUBLIC;
        GRANT SELECT ON TABLE v_workflow_summary TO mcp_writer;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mcp_writer;
    END IF;
END $$;
