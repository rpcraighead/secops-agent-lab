#!/usr/bin/env bash
set -euo pipefail

# Resets the Living Risk Register database back to the clean 6-risk baseline
# and clears the autonomous agent's in-memory deduplication cache.

if [[ -f .env ]]; then
  set -a; source .env; set +a
fi

DB_NAME="${RISK_DB_NAME:-risk_register}"
DB_USER="${RISK_DB_USER:-secops}"

docker compose exec -T postgres-risk psql -U "$DB_USER" -d "$DB_NAME" -c "TRUNCATE TABLE alerts, risk_history, risks, agent_audit_log RESTART IDENTITY CASCADE;"
docker compose exec -T postgres-risk psql -U "$DB_USER" -d "$DB_NAME" < postgres/02_seed_baseline.sql
curl -fsS -X POST http://127.0.0.1:8300/api/reset-seen >/dev/null || true

echo "Living Risk Register reset to baseline."
