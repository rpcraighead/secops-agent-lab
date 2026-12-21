-- Host Processes & Software-Version Inventory Schema

CREATE TABLE IF NOT EXISTS host_processes (
    id              BIGSERIAL PRIMARY KEY,
    asset_hostname  TEXT NOT NULL REFERENCES assets(hostname) ON DELETE CASCADE,
    pid             INTEGER NOT NULL,
    ppid            INTEGER NOT NULL DEFAULT 0,
    username        TEXT NOT NULL DEFAULT '',
    process_name    TEXT NOT NULL,
    cmdline         TEXT NOT NULL DEFAULT '',
    cpu_pct         NUMERIC(5,1) NOT NULL DEFAULT 0,
    mem_pct         NUMERIC(5,1) NOT NULL DEFAULT 0,
    rss_mb          NUMERIC(8,1) NOT NULL DEFAULT 0,
    listen_ports    TEXT NOT NULL DEFAULT '',
    package_name    TEXT NOT NULL DEFAULT '',
    package_version TEXT NOT NULL DEFAULT '',
    collected_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_hostname, pid)
);

CREATE TABLE IF NOT EXISTS host_packages (
    id               BIGSERIAL PRIMARY KEY,
    asset_hostname   TEXT NOT NULL REFERENCES assets(hostname) ON DELETE CASCADE,
    package_name     TEXT NOT NULL,
    version          TEXT NOT NULL,
    arch             TEXT NOT NULL DEFAULT '',
    ecosystem        TEXT NOT NULL DEFAULT '',
    is_running       BOOLEAN NOT NULL DEFAULT FALSE,
    matched_cves     INTEGER NOT NULL DEFAULT 0,
    highest_severity TEXT NOT NULL DEFAULT '',
    collected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_hostname, package_name, ecosystem)
);

CREATE INDEX IF NOT EXISTS idx_host_packages_running ON host_packages (asset_hostname, is_running);
CREATE INDEX IF NOT EXISTS idx_host_packages_vulns ON host_packages (asset_hostname, matched_cves DESC);
CREATE INDEX IF NOT EXISTS idx_host_processes_host ON host_processes (asset_hostname);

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
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'host_inventory_sync') AS last_inventory_sync;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') THEN
        GRANT SELECT ON TABLE host_processes, host_packages, v_workflow_summary TO grafana_ro;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_writer') THEN
        -- Snapshot replacement requires DELETE on inventory snapshot tables only;
        -- agent_audit_log remains strictly append-only.
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE host_processes, host_packages TO mcp_writer;
        GRANT SELECT ON TABLE v_workflow_summary TO mcp_writer;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mcp_writer;
    END IF;
END $$;
