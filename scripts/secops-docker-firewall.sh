#!/usr/bin/env bash
set -euo pipefail

# Isolate target fleet VMs from control-plane Docker services.
# Targets may ONLY send telemetry to Graylog ingest ports (5044/tcp, 5140/tcp+udp, 12201/tcp+udp).
# Control plane outbound scrapes (9100/9182) are allowed back via ESTABLISHED,RELATED.

EXT_IF="${EXT_IF:-eth0}"
TARGET_IPS=(
  192.168.8.211
  192.168.8.212
  192.168.8.213
  192.168.8.214
)

iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER

# Allow return traffic for control-plane initiated connections (Prometheus scrapes, banners, etc.)
iptables -A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow ONLY log ingest from targets; drop all other traffic from targets to Docker containers
for ip in "${TARGET_IPS[@]}"; do
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -p tcp --dport 5044 -j ACCEPT
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -p tcp --dport 5140 -j ACCEPT
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -p udp --dport 5140 -j ACCEPT
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -p tcp --dport 12201 -j ACCEPT
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -p udp --dport 12201 -j ACCEPT
  iptables -A DOCKER-USER -i "$EXT_IF" -s "$ip" -j DROP
done

iptables -A DOCKER-USER -j RETURN
