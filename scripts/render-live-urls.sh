#!/usr/bin/env bash
set -euo pipefail

# Substitutes placeholder IPs (192.0.2.10 / 192.0.2.200) inside the deployed
# Grafana dashboards and seed SQL using live values from .env.
# Run ONLY on the deployment host (never commit rendered output to Git).

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

if [[ ! -f .env ]]; then
  echo "ERROR: .env not found in $REPO_ROOT" >&2
  exit 1
fi

set -a
source .env
set +a

CORE_HOST="${LAB_CORE_HOST:-192.0.2.10}"
PVE_TARGET="${PVE_HOST:-192.0.2.200}"

for f in grafana/provisioning/dashboards/*.json postgres/02_seed_baseline.sql; do
  if [[ -f "$f" ]]; then
    sed -i "s|192\.0\.2\.10|${CORE_HOST}|g; s|192\.0\.2\.200|${PVE_TARGET}|g" "$f"
  fi
done

echo "Rendered live URLs using LAB_CORE_HOST=${CORE_HOST} and PVE_HOST=${PVE_TARGET}."
