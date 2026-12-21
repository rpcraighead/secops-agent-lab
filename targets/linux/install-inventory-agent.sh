#!/usr/bin/env bash
set -euo pipefail

# Installs the lightweight CyberFlight read-only process & package inventory agent,
# and optionally full telemetry (static Prometheus node_exporter :9100 + rsyslog -> Graylog :5140).
# Usage: sudo bash install-inventory-agent.sh <SECOPS_CORE_IP> [ALLOW_EXTRA_CSV] [inventory-only|full]

CORE_IP="${1:-${LAB_CORE_HOST:-192.0.2.10}}"
ALLOW_EXTRA="${2:-}"
INSTALL_MODE="${3:-inventory-only}"
NE_VER="1.8.2"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="/opt/cyberflight-inventory"
DATA_DIR="/var/lib/cyberflight-inventory"
SNAP_FILE="${DATA_DIR}/snapshot.json"

if command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="$(command -v python)"
else
  echo "ERROR: Neither python3 nor python found." >&2
  exit 1
fi

if [[ "$INSTALL_MODE" == "full" ]]; then
  if ! command -v node_exporter >/dev/null 2>&1 && [[ ! -x /usr/local/bin/node_exporter ]]; then
    ARCH="$(uname -m)"
    case "$ARCH" in
      x86_64|amd64) NE_ARCH="amd64" ;;
      aarch64|arm64) NE_ARCH="arm64" ;;
      *) NE_ARCH="amd64" ;;
    esac
    curl -fsSL -o /tmp/ne.tgz "https://github.com/prometheus/node_exporter/releases/download/v${NE_VER}/node_exporter-${NE_VER}.linux-${NE_ARCH}.tar.gz"
    tar -xzf /tmp/ne.tgz -C /tmp
    install -o root -g root -m 0755 "/tmp/node_exporter-${NE_VER}.linux-${NE_ARCH}/node_exporter" /usr/local/bin/node_exporter
    rm -rf /tmp/ne.tgz "/tmp/node_exporter-${NE_VER}.linux-${NE_ARCH}"
  fi
  id -u node_exporter >/dev/null 2>&1 || useradd --no-create-home --shell /sbin/nologin node_exporter
  cat > /etc/systemd/system/node_exporter.service <<UNIT
[Unit]
Description=Prometheus Node Exporter
After=network-online.target

[Service]
User=node_exporter
ExecStart=/usr/local/bin/node_exporter
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now node_exporter

  if command -v rsyslogd >/dev/null 2>&1 && [[ -d /etc/rsyslog.d ]]; then
    cat > /etc/rsyslog.d/90-graylog.conf <<EOF
*.* @${CORE_IP}:5140
EOF
    systemctl enable --now rsyslog >/dev/null 2>&1 || true
    systemctl restart rsyslog >/dev/null 2>&1 || true
    logger -t cyberflight-init "host telemetry active -> ${CORE_IP}:5140" || true
  fi
fi

if id -u node_exporter >/dev/null 2>&1; then
  HTTP_USER="node_exporter"
else
  HTTP_USER="nobody"
fi

ALLOW_LIST="${CORE_IP},127.0.0.1"
if [[ -n "$ALLOW_EXTRA" ]]; then
  ALLOW_LIST="${ALLOW_LIST},${ALLOW_EXTRA}"
fi

mkdir -p "$APP_DIR" "$DATA_DIR"
install -o root -g root -m 0755 "${SCRIPT_DIR}/cyberflight-inventory.py" "${APP_DIR}/cyberflight-inventory.py"
chmod 0755 "$DATA_DIR"

cat > /etc/systemd/system/cyberflight-inventory-collect.service <<UNIT
[Unit]
Description=CyberFlight host process & software-version inventory collector
After=local-fs.target network.target

[Service]
Type=oneshot
ExecStart=${PY_BIN} ${APP_DIR}/cyberflight-inventory.py --collect --out ${SNAP_FILE}
UNIT

cat > /etc/systemd/system/cyberflight-inventory-collect.timer <<UNIT
[Unit]
Description=Run CyberFlight inventory collector periodically

[Timer]
OnBootSec=15s
OnUnitActiveSec=10min
Unit=cyberflight-inventory-collect.service

[Install]
WantedBy=timers.target
UNIT

cat > /etc/systemd/system/cyberflight-inventory-http.service <<UNIT
[Unit]
Description=CyberFlight read-only inventory snapshot HTTP server (:9101)
After=network-online.target cyberflight-inventory-collect.service
Wants=network-online.target

[Service]
Type=simple
User=${HTTP_USER}
Environment=INVENTORY_ALLOW_FROM=${ALLOW_LIST}
ExecStart=${PY_BIN} ${APP_DIR}/cyberflight-inventory.py --serve --file ${SNAP_FILE} --port 9101
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl start cyberflight-inventory-collect.service
systemctl enable --now cyberflight-inventory-collect.timer
systemctl restart cyberflight-inventory-http.service || systemctl enable --now cyberflight-inventory-http.service
systemctl enable cyberflight-inventory-http.service >/dev/null 2>&1 || true

if command -v ufw >/dev/null 2>&1 && systemctl is-active --quiet ufw; then
  ufw allow from "${CORE_IP}" to any port 9101 proto tcp >/dev/null 2>&1 || true
  if [[ "$INSTALL_MODE" == "full" ]]; then
    ufw allow from "${CORE_IP}" to any port 9100 proto tcp >/dev/null 2>&1 || true
  fi
fi

if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-rich-rule="rule family='ipv4' source address='${CORE_IP}' port port='9101' protocol='tcp' accept" >/dev/null 2>&1 || true
  if [[ "$INSTALL_MODE" == "full" ]]; then
    firewall-cmd --permanent --add-rich-rule="rule family='ipv4' source address='${CORE_IP}' port port='9100' protocol='tcp' accept" >/dev/null 2>&1 || true
  fi
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

echo "CyberFlight agent installed (mode=${INSTALL_MODE}, python=${PY_BIN}, http_user=${HTTP_USER}, allow=${ALLOW_LIST})."
