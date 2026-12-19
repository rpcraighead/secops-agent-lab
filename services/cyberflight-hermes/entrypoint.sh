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
import base64
import hashlib
import os
import secrets
from pathlib import Path

def scrypt_hash(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt$16384$8$1${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"

hermes_home = Path(os.environ["HERMES_HOME"])
tmpl = Path("/opt/hermes/config.yaml.tmpl").read_text()

web_user = os.environ.get("HERMES_WEB_USER", "admin")
web_pass = os.environ.get("HERMES_WEB_PASSWORD", "").strip()
if not web_pass:
    web_pass = secrets.token_urlsafe(16)
    print(f"[cyberflight-hermes] Generated ephemeral dashboard password for {web_user}: {web_pass}", flush=True)

repl = {
    "__LLM_MODEL__": os.environ.get("LLM_MODEL", "qwen4:35b"),
    "__LLM_BASE_URL__": os.environ.get("LLM_BASE_URL", "http://192.0.2.50:8080/v1"),
    "__LLM_FALLBACK_MODEL__": os.environ.get("LLM_FALLBACK_MODEL", "qwen3:4b"),
    "__LLM_FALLBACK_BASE_URL__": os.environ.get("LLM_FALLBACK_BASE_URL", "http://192.0.2.50:11434/v1"),
    "__HERMES_PUBLIC_URL__": os.environ.get("HERMES_PUBLIC_URL", "https://192.0.2.10:8444/hermes"),
    "__HERMES_WEB_USER__": web_user,
    "__HERMES_WEB_PASSWORD_HASH__": scrypt_hash(web_pass),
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
]
env_path.write_text("\n".join(env_lines) + "\n")
os.chmod(env_path, 0o600)
PY

echo "[cyberflight-hermes] Starting Hermes Dashboard (:9119) and Gateway (:8642)..."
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
