#!/usr/bin/env bash
set -euo pipefail

# Deploys official DFIR-IRIS v2.4.29 on port 8443 inside ./iris-web/
# and writes the generated admin API key into .env (chmod 600).

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

IRIS_DIR="${REPO_ROOT}/iris-web"
IRIS_TAG="${IRIS_TAG:-v2.4.29}"
IRIS_PORT="${IRIS_PORT:-8443}"

if [[ ! -d "$IRIS_DIR" ]]; then
  git clone --depth 1 --branch "$IRIS_TAG" https://github.com/dfir-iris/iris-web.git "$IRIS_DIR"
fi

cd "$IRIS_DIR"
if [[ ! -f .env ]]; then
  cp .env.model .env
fi

# Bind nginx HTTPS to port 8443 instead of 443
if grep -q '^INTERFACE_HTTPS_PORT=' .env; then
  sed -i "s/^INTERFACE_HTTPS_PORT=.*/INTERFACE_HTTPS_PORT=${IRIS_PORT}/" .env
else
  echo "INTERFACE_HTTPS_PORT=${IRIS_PORT}" >> .env
fi

# Disable optional external update checks / ensure clean startup
chmod 600 .env
docker compose up -d

echo "Waiting for DFIR-IRIS app to initialize database & admin user..."
for i in $(seq 1 40); do
  if docker compose exec -T app curl -ksf https://127.0.0.1:443/login >/dev/null 2>&1 || curl -ksf "https://127.0.0.1:${IRIS_PORT}/login" >/dev/null 2>&1; then
    break
  fi
  sleep 4
done

# Extract admin API key directly from the IRIS database inside app/db container
ADMIN_KEY="$(docker compose exec -T db psql -U postgres -d iris_db -tAc "SELECT api_key FROM \"user\" WHERE id=1 LIMIT 1;" 2>/dev/null | tr -d '[:space:]' || true)"

if [[ -z "$ADMIN_KEY" ]]; then
  ADMIN_KEY="$(docker compose exec -T app python3 -c "from app import db; from app.models.authorization import User; u=User.query.filter_by(user='administrator').first(); print(u.api_key if u else '')" 2>/dev/null | tail -n 1 | tr -d '[:space:]' || true)"
fi

if [[ -n "$ADMIN_KEY" && -f "${REPO_ROOT}/.env" ]]; then
  if grep -q '^IRIS_API_KEY=' "${REPO_ROOT}/.env"; then
    sed -i "s|^IRIS_API_KEY=.*|IRIS_API_KEY=${ADMIN_KEY}|" "${REPO_ROOT}/.env"
  else
    echo "IRIS_API_KEY=${ADMIN_KEY}" >> "${REPO_ROOT}/.env"
  fi
  chmod 600 "${REPO_ROOT}/.env"
  echo "IRIS_API_KEY saved to ${REPO_ROOT}/.env (length ${#ADMIN_KEY})."
else
  echo "WARN: Could not auto-extract IRIS_API_KEY. Set it manually in ${REPO_ROOT}/.env after checking DFIR-IRIS UI."
fi

# Print initial generated admin password location (do not log secrets to stdout if unset)
echo "DFIR-IRIS deployed at https://<LAB_CORE_HOST>:${IRIS_PORT}"
docker compose logs app 2>/dev/null | grep -i "administrator" | tail -n 5 || true
