-- Living Risk Register Schema for secops-agent-lab

CREATE TABLE IF NOT EXISTS assets (
    hostname         TEXT PRIMARY KEY,
    os_name          TEXT NOT NULL,
    lifecycle_status TEXT NOT NULL CHECK (lifecycle_status IN ('supported', 'eol', 'extended')),
    environment      TEXT NOT NULL DEFAULT 'lab',
    criticality      TEXT NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    role             TEXT NOT NULL,
    owner            TEXT NOT NULL,
    notes            TEXT DEFAULT '',
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS risks (
    risk_id               TEXT PRIMARY KEY,
    asset_hostname        TEXT NOT NULL REFERENCES assets(hostname) ON DELETE CASCADE,
    title                 TEXT NOT NULL,
    category              TEXT NOT NULL,
    inherent_likelihood   SMALLINT NOT NULL CHECK (inherent_likelihood BETWEEN 1 AND 5),
    inherent_impact       SMALLINT NOT NULL CHECK (inherent_impact BETWEEN 1 AND 5),
    inherent_score        SMALLINT GENERATED ALWAYS AS (inherent_likelihood * inherent_impact) STORED,
    residual_likelihood   SMALLINT NOT NULL CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_impact       SMALLINT NOT NULL CHECK (residual_impact BETWEEN 1 AND 5),
    residual_score        SMALLINT GENERATED ALWAYS AS (residual_likelihood * residual_impact) STORED,
    severity              TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status                TEXT NOT NULL CHECK (status IN ('unaccepted', 'accepted', 'mitigating', 'escalated', 'closed')),
    policy_ref            TEXT DEFAULT '',
    compensating_controls TEXT DEFAULT '',
    acceptance_owner      TEXT DEFAULT '',
    acceptance_expiry     DATE,
    graylog_query_url     TEXT DEFAULT '',
    iris_case_id          TEXT DEFAULT '',
    iris_case_url         TEXT DEFAULT '',
    evidence_summary      TEXT DEFAULT '',
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS risk_history (
    id                  BIGSERIAL PRIMARY KEY,
    recorded_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    risk_id             TEXT NOT NULL REFERENCES risks(risk_id) ON DELETE CASCADE,
    inherent_score      SMALLINT NOT NULL,
    residual_score      SMALLINT NOT NULL,
    status              TEXT NOT NULL,
    source              TEXT NOT NULL DEFAULT 'system'
);

CREATE TABLE IF NOT EXISTS alerts (
    id                  BIGSERIAL PRIMARY KEY,
    alert_key           TEXT UNIQUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    asset_hostname      TEXT NOT NULL,
    rule_id             TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    summary             TEXT NOT NULL,
    sanitized_evidence  TEXT DEFAULT '',
    graylog_message_id  TEXT DEFAULT '',
    iris_case_id        TEXT DEFAULT '',
    risk_id             TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS agent_audit_log (
    id                  BIGSERIAL PRIMARY KEY,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    caller              TEXT NOT NULL,
    tool_name           TEXT NOT NULL,
    guardrail_decision  TEXT NOT NULL CHECK (guardrail_decision IN ('allowed', 'sanitized', 'blocked')),
    guardrail_flag      TEXT DEFAULT '',
    args_summary        TEXT DEFAULT '',
    result_summary      TEXT DEFAULT ''
);

-- Views for Grafana Living Risk Register
CREATE OR REPLACE VIEW v_risk_summary AS
SELECT
    COUNT(*) FILTER (WHERE status <> 'closed') AS open_risks,
    COUNT(*) FILTER (WHERE status <> 'closed' AND severity = 'Critical') AS open_critical,
    COUNT(*) FILTER (WHERE status <> 'closed' AND severity = 'High') AS open_high,
    COUNT(*) FILTER (WHERE status IN ('unaccepted', 'escalated')) AS unaccepted_or_escalated,
    COUNT(*) FILTER (WHERE status = 'accepted') AS accepted_risks,
    COUNT(*) FILTER (WHERE status = 'accepted' AND acceptance_expiry IS NOT NULL AND acceptance_expiry <= CURRENT_DATE + INTERVAL '30 days') AS expiring_acceptances_30d,
    COUNT(*) FILTER (WHERE iris_case_id <> '' AND status <> 'closed') AS open_iris_cases,
    ROUND(AVG(inherent_score) FILTER (WHERE status <> 'closed'), 1) AS avg_inherent_score,
    ROUND(AVG(residual_score) FILTER (WHERE status <> 'closed'), 1) AS avg_residual_score
FROM risks;

CREATE OR REPLACE VIEW v_risk_matrix AS
SELECT
    residual_likelihood AS likelihood,
    residual_impact AS impact,
    COUNT(*) AS risk_count,
    STRING_AGG(risk_id, ', ' ORDER BY risk_id) AS risk_ids
FROM risks
WHERE status <> 'closed'
GROUP BY residual_likelihood, residual_impact;

CREATE OR REPLACE VIEW v_expiring_acceptances AS
SELECT
    risk_id,
    asset_hostname,
    title,
    policy_ref,
    acceptance_owner,
    acceptance_expiry,
    (acceptance_expiry - CURRENT_DATE) AS days_remaining,
    residual_score,
    severity
FROM risks
WHERE status = 'accepted'
  AND acceptance_expiry IS NOT NULL
ORDER BY acceptance_expiry ASC;
