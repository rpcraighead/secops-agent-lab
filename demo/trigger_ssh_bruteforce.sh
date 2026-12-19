#!/usr/bin/env bash
set -euo pipefail

# Demo Scenario: Simulate SSH brute-force burst logs from lab-legacy-centos7
# Sends benign simulated auth-failure events directly to Graylog Syslog :5140
# (never attacks real services or locks out SSH).

if [[ -f .env ]]; then
  set -a; source .env; set +a
fi

CORE_HOST="${LAB_CORE_HOST:-127.0.0.1}"
PORT="${GRAYLOG_SYSLOG_PORT:-5140}"

for i in 1 2 3 4 5; do
  TS="$(date '+%b %e %H:%M:%S')"
  MSG="<86>${TS} lab-legacy-centos7 sshd[410${i}]: Failed password for invalid user admin from 203.0.113.55 port $((50100 + i)) ssh2 SECOPS_SIM_SSH_BRUTE"
  printf '%s\n' "$MSG" | nc -u -w1 "$CORE_HOST" "$PORT" 2>/dev/null || python3 -c "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(sys.argv[1].encode(),('${CORE_HOST}',${PORT}))" "$MSG"
done

echo "Sent 5 simulated SSH brute-force events from lab-legacy-centos7 to ${CORE_HOST}:${PORT}."
echo "Wait ~25s for secops-agent to escalate RISK-005 and open a DFIR-IRIS case."
