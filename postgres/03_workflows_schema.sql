-- Scheduled SecOps Workflows Schema (CVE/KEV findings & job execution history)

CREATE TABLE IF NOT EXISTS cve_findings (
    id              BIGSERIAL PRIMARY KEY,
    cve_id          TEXT NOT NULL,
    source_feed     TEXT NOT NULL,
    asset_hostname  TEXT NOT NULL REFERENCES assets(hostname) ON DELETE CASCADE,
    component       TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    cvss_score      NUMERIC(3,1),
    in_cisa_kev     BOOLEAN NOT NULL DEFAULT FALSE,
    policy_ref      TEXT DEFAULT '',
    risk_posture    TEXT NOT NULL CHECK (risk_posture IN ('unaccepted', 'accepted_compensated', 'escalated')),
    summary         TEXT NOT NULL,
    advisory_url    TEXT DEFAULT '',
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (cve_id, asset_hostname)
);

CREATE TABLE IF NOT EXISTS scheduled_jobs (
    id              BIGSERIAL PRIMARY KEY,
    job_name        TEXT NOT NULL,
    cadence         TEXT NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status          TEXT NOT NULL CHECK (status IN ('ok', 'warning', 'error')),
    items_checked   INTEGER NOT NULL DEFAULT 0,
    findings_count  INTEGER NOT NULL DEFAULT 0,
    summary         TEXT DEFAULT ''
);

CREATE OR REPLACE VIEW v_workflow_summary AS
SELECT
    (SELECT COUNT(*) FROM cve_findings) AS total_cves,
    (SELECT COUNT(*) FROM cve_findings WHERE in_cisa_kev) AS kev_matches,
    (SELECT COUNT(*) FROM cve_findings WHERE risk_posture = 'unaccepted') AS unaccepted_cves,
    (SELECT COUNT(*) FROM cve_findings WHERE risk_posture = 'accepted_compensated') AS compensated_cves,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'cve_kev_sweep') AS last_cve_sweep,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'infra_posture_review') AS last_infra_review,
    (SELECT MAX(finished_at) FROM scheduled_jobs WHERE job_name = 'acceptance_expiry_check') AS last_expiry_check;
