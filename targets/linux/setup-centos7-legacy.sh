#!/usr/bin/env bash
set -euo pipefail

# Instruments CentOS 7 (EOL) without relying on dead yum mirrors:
# - Installs static Prometheus node_exporter (:9100)
# - Forwards rsyslog to Graylog (:5140 UDP)

GRAYLOG_HOST="${1:-${LAB_CORE_HOST:-192.0.2.10}}"
NE_VER="1.8.2"

if ! command -v node_exporter >/dev/null 2>&1; then
  curl -fsSL -o /tmp/ne.tgz "https://github.com/prometheus/node_exporter/releases/download/v${NE_VER}/node_exporter-${NE_VER}.linux-amd64.tar.gz"
  tar -xzf /tmp/ne.tgz -C /tmp
  cp "/tmp/node_exporter-${NE_VER}.linux-amd64/node_exporter" /usr/local/bin/node_exporter
  chmod +x /usr/local/bin/node_exporter
  rm -rf /tmp/ne.tgz "/tmp/node_exporter-${NE_VER}.linux-amd64"
fi

id -u node_exporter >/dev/null 2>&1 || useradd --no-create-home --shell /sbin/nologin node_exporter

cat > /etc/systemd/system/node_exporter.service <<'UNIT'
[Unit]
Description=Prometheus Node Exporter
After=network-online.target

[Service]
User=node_exporter
ExecStart=/usr/local/bin/node_exporter
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now node_exporter

if systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port=9100/tcp || true
  firewall-cmd --reload || true
fi

cat > /etc/rsyslog.d/90-graylog.conf <<EOF
*.* @${GRAYLOG_HOST}:5140
EOF

systemctl restart rsyslog || true
logger -t secops-init "lab-legacy-centos7 telemetry active -> ${GRAYLOG_HOST}:5140"
echo "CentOS 7 instrumentation complete."
