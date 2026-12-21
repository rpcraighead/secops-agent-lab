#!/usr/bin/env bash
set -euo pipefail

IRIS_ENV_FILE="${IRIS_ENV_FILE:-/opt/secops-agent-lab/iris-web/.env}"
LAB_ENV_FILE="${LAB_ENV_FILE:-/opt/secops-agent-lab/.env}"
CONTAINER="${IRIS_APP_CONTAINER:-iriswebapp_app}"

read_env_var() {
  local file="$1"
  local key="$2"
  if [[ ! -f "$file" ]]; then
    return 0
  fi
  local line
  line="$(grep -E "^${key}=" "$file" | tail -n 1 || true)"
  if [[ -z "$line" ]]; then
    return 0
  fi
  local val="${line#*=}"
  val="${val%$'\r'}"
  val="${val#\"}"
  val="${val%\"}"
  val="${val#\'}"
  val="${val%\'}"
  val="${val%/}"
  printf '%s' "$val"
}

OIDC_ISSUER_URL="$(read_env_var "$IRIS_ENV_FILE" "OIDC_ISSUER_URL")"
IRIS_URL="$(read_env_var "$LAB_ENV_FILE" "IRIS_URL")"

if [[ -z "$OIDC_ISSUER_URL" || -z "$IRIS_URL" ]]; then
  echo "Warning: OIDC_ISSUER_URL or IRIS_URL missing (checked ${IRIS_ENV_FILE} and ${LAB_ENV_FILE}); skipping IRIS OIDC guard."
  exit 0
fi

DISCOVERY_URL="${OIDC_ISSUER_URL}/.well-known/openid-configuration"
LOGIN_URL="${IRIS_URL}/oidc-login"

check_oidc_redirect() {
  local headers code location
  headers="$(curl -sS --max-time 5 -D - -o /dev/null "$LOGIN_URL" 2>/dev/null || true)"
  code="$(printf '%s\n' "$headers" | awk 'toupper($1) ~ /^HTTP\// { c=$2 } END { print c+0 }')"
  location="$(printf '%s\n' "$headers" | awk 'tolower($1) == "location:" { $1=""; sub(/^ /, ""); sub(/\r$/, ""); l=$0 } END { print l }')"
  LAST_CODE="$code"
  LAST_LOCATION="$location"
  if [[ "$code" -eq 302 && "$location" == *"/application/o/authorize"* ]]; then
    return 0
  fi
  return 1
}

# Phase 1: Wait up to 120s (60 x 2s) for OIDC discovery endpoint to respond 2xx.
discovery_ok=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 5 -o /dev/null "$DISCOVERY_URL" 2>/dev/null; then
    discovery_ok=1
    break
  fi
  sleep 2
done
if [[ "$discovery_ok" -ne 1 ]]; then
  echo "Error: OIDC discovery endpoint did not become ready within 120s: ${DISCOVERY_URL}" >&2
  exit 1
fi

# Phase 2: Wait up to 60s (30 x 2s) for IRIS proxy to respond with non-gateway code.
iris_reachable=0
last_probe="000"
for _ in $(seq 1 30); do
  last_probe="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "$LOGIN_URL" 2>/dev/null || echo "000")"
  case "$last_probe" in
    000|502|503|504)
      sleep 2
      ;;
    *)
      iris_reachable=1
      break
      ;;
  esac
done
if [[ "$iris_reachable" -ne 1 ]]; then
  echo "Warning: IRIS endpoint stayed unreachable (${last_probe}) after 60s: ${LOGIN_URL}" >&2
fi

# Phase 3: Check if /oidc-login already redirects cleanly to Authentik authorize.
LAST_CODE=0
LAST_LOCATION=""
if check_oidc_redirect; then
  echo "IRIS OIDC healthy (HTTP 302)"
  exit 0
fi

# Phase 4: Restart iriswebapp_app so it reloads OIDC discovery metadata, then verify.
echo "IRIS OIDC check returned HTTP ${LAST_CODE} (location='${LAST_LOCATION}'); restarting ${CONTAINER}..."
docker restart "$CONTAINER" >/dev/null

for _ in $(seq 1 30); do
  if check_oidc_redirect; then
    echo "IRIS OIDC recovered after restart (HTTP 302)"
    exit 0
  fi
  sleep 2
done

echo "Error: IRIS OIDC failed to recover after restarting ${CONTAINER} (last HTTP ${LAST_CODE}, location='${LAST_LOCATION}')" >&2
exit 1
