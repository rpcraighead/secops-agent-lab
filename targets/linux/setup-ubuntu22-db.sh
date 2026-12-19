#!/usr/bin/env bash
set -euo pipefail

# Instruments Ubuntu 22.04:
# - Installs qemu-guest-agent and static node_exporter (:9100)
# - Forwards rsyslog to Graylog (:5140 UDP)
# - Runs a lightweight simulated legacy PHP 7.4 partner service on :8089

GRAYLOG_HOST="${1:-${LAB_CORE_HOST:-192.0.2.10}}"
NE_VER="1.8.2"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq qemu-guest-agent rsyslog curl >/dev/null
systemctl enable --now qemu-guest-agent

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

mkdir -p /opt/legacy-partner-php
cat > /opt/legacy-partner-php/server.py <<'PY'
#!/usr/bin/env python3
"""Simulated legacy PHP 7.4 partner adapter (RA-2026-002) logging to syslog."""
import http.server
import subprocess

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        subprocess.run(
            ["logger", "-t", "legacy-partner-php", f"GET {self.path} from={self.client_address[0]} runtime=php7.4 policy=RA-2026-002"],
            check=False,
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Powered-By", "PHP/7.4.33 (Lab-Simulated)")
        self.end_headers()
        self.wfile.write(b"Simulated Legacy Partner Adapter (PHP 7.4 - Policy RA-2026-002)\n")

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 8089), Handler).serve_forever()
PY
chmod +x /opt/legacy-partner-php/server.py

cat > /etc/systemd/system/legacy-partner-php.service <<'UNIT'
[Unit]
Description=Simulated Legacy PHP 7.4 Partner Adapter (RA-2026-002)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/legacy-partner-php/server.py
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now node_exporter legacy-partner-php

cat > /etc/rsyslog.d/90-graylog.conf <<EOF
*.* @${GRAYLOG_HOST}:5140
EOF

systemctl enable --now rsyslog
systemctl restart rsyslog
logger -t secops-init "lab-db-ubuntu22 telemetry active -> ${GRAYLOG_HOST}:5140"
echo "Ubuntu 22.04 instrumentation complete."
