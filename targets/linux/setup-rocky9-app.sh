#!/usr/bin/env bash
set -euo pipefail

# Instruments Rocky Linux 9:
# - Installs static node_exporter (:9100)
# - Forwards rsyslog to Graylog (:5140 UDP)
# - Runs a lightweight simulated legacy Java 8 / Tomcat service on :8088
#   that logs HTTP probes (including compensating-control violations) to syslog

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

mkdir -p /opt/legacy-tomcat
cat > /opt/legacy-tomcat/server.py <<'PY'
#!/usr/bin/env python3
"""Simulated legacy Java 8 / Tomcat endpoint (RA-2026-001) logging to syslog."""
import http.server
import subprocess
import urllib.parse

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = urllib.parse.unquote_plus(self.path)
        client = self.client_address[0]
        msg = f"GET {path} from={client} runtime=java8/tomcat8.5 policy=RA-2026-001"
        if any(k in path.lower() for k in ("jndi", "ldap://", "rmi://", "../", "egress", "secops_sim_bypass", "path_traversal")):
            msg = f"ALERT EGRESS_BLOCKED path_traversal/jndi probe detected: {msg}"
        subprocess.run(["logger", "-t", "legacy-tomcat", msg], check=False)
        body = (
            b"Simulated Legacy Customer App (Java 8 / Tomcat 8.5 - Policy RA-2026-001)\n"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Server", "Apache-Coyote/1.1 (Lab-Simulated)")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    http.server.ThreadingHTTPServer(("0.0.0.0", 8088), Handler).serve_forever()
PY
chmod +x /opt/legacy-tomcat/server.py

cat > /etc/systemd/system/legacy-tomcat.service <<'UNIT'
[Unit]
Description=Simulated Legacy Java 8 / Tomcat App (RA-2026-001)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/legacy-tomcat/server.py
Restart=always

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now node_exporter legacy-tomcat

if systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port=9100/tcp || true
  firewall-cmd --permanent --add-port=8088/tcp || true
  firewall-cmd --reload || true
fi

cat > /etc/rsyslog.d/90-graylog.conf <<EOF
*.* @${GRAYLOG_HOST}:5140
EOF

systemctl enable --now rsyslog || true
systemctl restart rsyslog || true
logger -t secops-init "lab-app-rocky9 telemetry active -> ${GRAYLOG_HOST}:5140"
echo "Rocky 9 instrumentation complete."
