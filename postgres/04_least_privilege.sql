-- Least-privilege PostgreSQL roles for CyberFlight Living Risk Register.
-- Apply with: psql -v grafana_ro_pw="..." -v mcp_writer_pw="..." -f 04_least_privilege.sql
-- Role 1: grafana_ro  (read-only for Grafana dashboards)
-- Role 2: mcp_writer  (SELECT/INSERT/UPDATE on operational tables; SELECT/INSERT ONLY on agent_audit_log)

\set ON_ERROR_STOP on

SELECT format('CREATE ROLE grafana_ro LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'grafana_ro_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'grafana_ro') \gexec
ALTER ROLE grafana_ro WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'grafana_ro_pw';

SELECT format('CREATE ROLE mcp_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'mcp_writer_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mcp_writer') \gexec
ALTER ROLE mcp_writer WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'mcp_writer_pw';

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE risk_register FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;

-- grafana_ro: strictly read-only
GRANT CONNECT ON DATABASE risk_register TO grafana_ro;
GRANT USAGE ON SCHEMA public TO grafana_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO grafana_ro;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO grafana_ro;

-- mcp_writer: operational read/write, NO TRUNCATE/DELETE, append-only on agent_audit_log
GRANT CONNECT ON DATABASE risk_register TO mcp_writer;
GRANT USAGE ON SCHEMA public TO mcp_writer;
GRANT SELECT, INSERT, UPDATE ON TABLE
  assets,
  risks,
  risk_history,
  alerts,
  cve_findings,
  scheduled_jobs,
  vuln_scan_findings,
  telemetry_health,
  digest_reports,
  cve_tickets
TO mcp_writer;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  host_processes,
  host_packages
TO mcp_writer;
GRANT SELECT, INSERT ON TABLE alert_notifications TO mcp_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE alert_notifications FROM mcp_writer, PUBLIC;
GRANT SELECT ON TABLE
  v_risk_summary,
  v_risk_matrix,
  v_expiring_acceptances,
  v_workflow_summary
TO mcp_writer;
GRANT SELECT, INSERT ON TABLE agent_audit_log TO mcp_writer;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE agent_audit_log FROM mcp_writer, PUBLIC;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mcp_writer;
