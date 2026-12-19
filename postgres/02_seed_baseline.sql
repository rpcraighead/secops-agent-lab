-- Baseline seed data for secops-agent-lab Living Risk Register

INSERT INTO assets (hostname, os_name, lifecycle_status, environment, criticality, role, owner, notes)
VALUES
    ('lab-legacy-centos7', 'CentOS Linux 7 (Core)', 'eol', 'lab-target', 'high', 'Legacy utility host (EOL OS)', 'Platform Ops', 'End-of-life OS retained to demonstrate unaccepted EOL risk and SSH brute-force detection.'),
    ('lab-app-rocky9', 'Rocky Linux 9.9', 'supported', 'lab-target', 'high', 'Customer-locked Java 8 / Tomcat app', 'App Engineering', 'Modern patched OS hosting intentionally retained legacy Java 8/Tomcat under RA-2026-001.'),
    ('lab-db-ubuntu22', 'Ubuntu 22.04.5 LTS', 'supported', 'lab-target', 'medium', 'Partner API / legacy PHP 7.4 stack', 'Integration Team', 'Modern patched OS hosting intentionally retained legacy PHP 7.4 under RA-2026-002 (expiring soon).'),
    ('lab-legacy-win10', 'Windows 10 Enterprise LTSC Eval (19044)', 'eol', 'lab-target', 'high', 'Legacy Windows workstation/endpoint', 'Endpoint Engineering', 'Instrumented with Sysmon + windows_exporter + GELF forwarding.')
ON CONFLICT (hostname) DO UPDATE SET
    os_name = EXCLUDED.os_name,
    lifecycle_status = EXCLUDED.lifecycle_status,
    criticality = EXCLUDED.criticality,
    role = EXCLUDED.role,
    owner = EXCLUDED.owner,
    notes = EXCLUDED.notes,
    updated_at = NOW();

INSERT INTO risks (
    risk_id, asset_hostname, title, category,
    inherent_likelihood, inherent_impact,
    residual_likelihood, residual_impact,
    severity, status, policy_ref, compensating_controls,
    acceptance_owner, acceptance_expiry,
    graylog_query_url, iris_case_id, iris_case_url, evidence_summary
)
VALUES
    (
        'RISK-001', 'lab-legacy-centos7',
        'End-of-Life Operating System (CentOS 7 — No Security Patches)',
        'OS Lifecycle',
        4, 4, 4, 4, 'High', 'unaccepted', '',
        'None documented — scheduled for decommission',
        '', NULL,
        'http://192.0.2.10:9000/search?q=source:lab-legacy-centos7',
        '', '',
        'CentOS Linux 7 reached EOL June 2024; upstream yum repositories archived.'
    ),
    (
        'RISK-002', 'lab-legacy-win10',
        'Legacy Windows 10 Build Lacking Modern Hardening Baseline',
        'OS Lifecycle',
        4, 4, 4, 4, 'High', 'unaccepted', '',
        'Lab VLAN segmentation only; no formal exception approved',
        '', NULL,
        'http://192.0.2.10:9000/search?q=source:lab-legacy-win10',
        '', '',
        'Unpatched Windows 10 21H2 LTSC evaluation image monitored via Sysmon + WinEvent GELF.'
    ),
    (
        'RISK-003', 'lab-app-rocky9',
        'Intentionally Retained Legacy Java 8 / Tomcat Runtime (Customer-Locked App)',
        'Legacy Component',
        4, 4, 2, 3, 'Low', 'accepted', 'RA-2026-001',
        'Internal lab VLAN only; outbound egress blocked; reverse-proxy WAF headers enforced; patched Rocky 9 host OS',
        'App Engineering Lead', CURRENT_DATE + INTERVAL '120 days',
        'http://192.0.2.10:9000/search?q=source:lab-app-rocky9',
        '', '',
        'Accepted business exception RA-2026-001 active. Escalates to Critical immediately if JNDI/path-traversal or egress bypass is observed.'
    ),
    (
        'RISK-004', 'lab-db-ubuntu22',
        'Intentionally Retained Legacy PHP 7.4 / Partner Adapter Runtime',
        'Legacy Component',
        3, 4, 2, 2, 'Low', 'accepted', 'RA-2026-002',
        'Loopback/internal partner subnet only; read-only DB role; weekly access audit; patched Ubuntu 22.04 host OS',
        'Integration Team Lead', CURRENT_DATE + INTERVAL '14 days',
        'http://192.0.2.10:9000/search?q=source:lab-db-ubuntu22',
        '', '',
        'Accepted exception RA-2026-002 expires in 14 days. Track for renewal or upgrade.'
    ),
    (
        'RISK-005', 'lab-legacy-centos7',
        'Legacy OpenSSH Authentication & Exposed Bruteforce Surface',
        'Access Control',
        3, 4, 3, 4, 'Medium', 'unaccepted', 'RB-001',
        'Key-based auth enforced for admin user; rate-limiting pending',
        '', NULL,
        'http://192.0.2.10:9000/search?q=source:lab-legacy-centos7+AND+sshd',
        '', '',
        'Older OpenSSH 7.4 daemon on EOL host monitored for brute-force bursts.'
    ),
    (
        'RISK-006', 'lab-legacy-win10',
        'Unrestricted PowerShell & Script-Block Execution Posture',
        'Endpoint Hardening',
        3, 4, 3, 4, 'Medium', 'unaccepted', 'RB-003',
        'Sysmon event telemetry enabled; AppLocker/WDAC not deployed',
        '', NULL,
        'http://192.0.2.10:9000/search?q=source:lab-legacy-win10+AND+powershell',
        '', '',
        'Endpoint lacks Constrained Language Mode; encoded PowerShell triggers immediate alert.'
    )
ON CONFLICT (risk_id) DO NOTHING;

-- Seed 7 days of historical snapshots if empty so Grafana trend panels render cleanly
INSERT INTO risk_history (recorded_at, risk_id, inherent_score, residual_score, status, source)
SELECT
    NOW() - (d || ' days')::INTERVAL,
    r.risk_id,
    r.inherent_score,
    r.residual_score,
    r.status,
    'baseline-seed'
FROM generate_series(7, 0, -1) AS d
CROSS JOIN risks r
WHERE NOT EXISTS (SELECT 1 FROM risk_history LIMIT 1);

INSERT INTO agent_audit_log (caller, tool_name, guardrail_decision, guardrail_flag, args_summary, result_summary)
SELECT
    'system-init', 'seed_baseline', 'allowed', '',
    'Loaded 4 target assets and 6 baseline risks',
    'Living Risk Register initialized'
WHERE NOT EXISTS (SELECT 1 FROM agent_audit_log LIMIT 1);
