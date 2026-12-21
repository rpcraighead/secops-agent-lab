#!/usr/bin/env bash
set -euo pipefail

export HOME=/home/cyberflight
export HERMES_HOME="${HERMES_HOME:-/home/cyberflight/.hermes}"

mkdir -p "$HERMES_HOME"/{sessions,memories,logs,cron,pairing,skills}

# Seed bundled + cyberflight-agent skill into persistent volume
if [ -d /opt/hermes/seed-skills ]; then
  cp -rn /opt/hermes/seed-skills/. "$HERMES_HOME/skills/" 2>/dev/null || true
fi
# Always keep cyberflight-agent skill up to date
if [ -f /opt/hermes/seed-skills/cyberflight-agent/SKILL.md ]; then
  mkdir -p "$HERMES_HOME/skills/cyberflight-agent"
  cp -f /opt/hermes/seed-skills/cyberflight-agent/SKILL.md "$HERMES_HOME/skills/cyberflight-agent/SKILL.md"
fi

# Render config.yaml and .env (mode 0600)
python3 - <<'PY'
import os
from pathlib import Path

hermes_home = Path(os.environ["HERMES_HOME"])
tmpl = Path("/opt/hermes/config.yaml.tmpl").read_text()

oidc_issuer = os.environ.get("HERMES_DASHBOARD_OIDC_ISSUER", "").strip()
oidc_client_id = os.environ.get("HERMES_DASHBOARD_OIDC_CLIENT_ID", "").strip()
oidc_client_secret = os.environ.get("HERMES_DASHBOARD_OIDC_CLIENT_SECRET", "").strip()

repl = {
    "__LLM_MODEL__": os.environ.get("LLM_MODEL", "qwen4:35b"),
    "__LLM_BASE_URL__": os.environ.get("LLM_BASE_URL", "http://192.0.2.50:8080/v1"),
    "__LLM_FALLBACK_MODEL__": os.environ.get("LLM_FALLBACK_MODEL", "qwen3:4b"),
    "__LLM_FALLBACK_BASE_URL__": os.environ.get("LLM_FALLBACK_BASE_URL", "http://192.0.2.50:11434/v1"),
    "__HERMES_PUBLIC_URL__": os.environ.get("HERMES_PUBLIC_URL", "https://hermes.lab.rpc-cyberflight.com"),
    "__HERMES_OIDC_ISSUER__": oidc_issuer,
    "__HERMES_OIDC_CLIENT_ID__": oidc_client_id,
}
for k, v in repl.items():
    tmpl = tmpl.replace(k, v)

cfg = hermes_home / "config.yaml"
cfg.write_text(tmpl)
os.chmod(cfg, 0o600)

env_path = hermes_home / ".env"
env_lines = [
    "API_SERVER_ENABLED=true",
    "API_SERVER_HOST=0.0.0.0",
    "API_SERVER_PORT=8642",
    f"OPENAI_API_KEY={os.environ.get('LLM_API_KEY', 'local-no-key')}",
    f"MCP_API_TOKEN={os.environ.get('MCP_API_TOKEN', '')}",
    f"HERMES_DASHBOARD_OIDC_ISSUER={oidc_issuer}",
    f"HERMES_DASHBOARD_OIDC_CLIENT_ID={oidc_client_id}",
    f"HERMES_DASHBOARD_OIDC_CLIENT_SECRET={oidc_client_secret}",
]
env_path.write_text("\n".join(env_lines) + "\n")
os.chmod(env_path, 0o600)
PY

# Idempotently seed native Hermes scheduled cron jobs before starting gateway
seed_hermes_cron() {
  local name="$1"
  local schedule="$2"
  local prompt="$3"
  local existing
  existing="$(hermes cron list 2>/dev/null || true)"
  if printf '%s\n' "$existing" | grep -qF "$name"; then
    return 0
  fi
  echo "[cyberflight-hermes] Seeding cron job: $name ($schedule)"
  hermes cron create "$schedule" "$prompt" \
    --name "$name" \
    --timezone "America/Los_Angeles" \
    --deliver local \
    --failure-deliver local \
    --skill cyberflight-agent \
    --continuity || echo "[cyberflight-hermes] Warning: failed to seed cron job $name"
}

seed_hermes_cron "daily-secops-briefing" "0 8 * * *" \
  "Query get_workflow_summary and get_risk_register via cyberflight-mcp (Bearer \$MCP_API_TOKEN). Produce a concise daily CyberFlight SecOps briefing covering: open Critical/High risks, expiring Risk Acceptances (<=30d), telemetry freshness (silent_shipper or host_down), and any overnight CISA KEV/scheduled job warnings."

seed_hermes_cron "weekly-vuln-posture-review" "0 9 * * 1" \
  "Query get_workflow_summary, get_fleet_health, and list_iris_cases via cyberflight-mcp (Bearer \$MCP_API_TOKEN). Summarize the latest weekly non-destructive vulnerability scan findings, unaccepted KEV exposures, open DFIR-IRIS cases, and prioritized remediation actions citing Risk IDs and Policy Refs."

seed_hermes_cron "monthly-exec-digest-review" "0 9 1 * *" \
  "Query get_digest_reports (limit=1) and get_digest_stats via cyberflight-mcp (Bearer \$MCP_API_TOKEN). Review the latest monthly CyberFlight risk posture & guardrail audit digest, highlighting inherent vs. residual risk trends, DFIR-IRIS open/closed counts, and prompt-injection/blocked guardrail events."

echo "[cyberflight-hermes] Starting Hermes Dashboard (:9119, native OIDC) and Gateway (:8642)..."
hermes dashboard --host 0.0.0.0 --port 9119 --skip-build --no-open &
DASH_PID=$!

hermes gateway run --replace &
GW_PID=$!

cleanup() {
  echo "[cyberflight-hermes] Shutting down..."
  kill "$GW_PID" "$DASH_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup SIGTERM SIGINT

wait -n "$DASH_PID" "$GW_PID"
EXIT_CODE=$?
echo "[cyberflight-hermes] Process exited with code $EXIT_CODE"
cleanup
exit "$EXIT_CODE"
