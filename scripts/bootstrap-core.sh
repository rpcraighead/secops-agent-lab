#!/usr/bin/env bash
set -euo pipefail

# Prepares an Ubuntu 24.04 host for running the secops-agent-lab stack:
# - Adds a 2 GiB swapfile (recommended on 10 GiB lab hosts)
# - Raises vm.max_map_count for OpenSearch
# - Installs Docker Engine + Compose plugin and operational helpers

export DEBIAN_FRONTEND=noninteractive

if ! swapon --show | grep -q /swapfile; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

cat > /etc/sysctl.d/99-opensearch.conf <<'SYSCTL'
vm.max_map_count=262144
vm.swappiness=10
SYSCTL
sysctl --system >/dev/null

apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg jq python3 git qemu-guest-agent rsync openssl
systemctl enable --now qemu-guest-agent

if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  . /etc/os-release
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${VERSION_CODENAME} stable" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

TARGET_USER="${SUDO_USER:-$USER}"
if id "$TARGET_USER" >/dev/null 2>&1; then
  usermod -aG docker "$TARGET_USER" || true
fi
systemctl enable --now docker

mkdir -p /opt/secops-agent-lab
if id "$TARGET_USER" >/dev/null 2>&1; then
  chown -R "${TARGET_USER}:${TARGET_USER}" /opt/secops-agent-lab
fi

echo "=== Host Bootstrap Complete ==="
docker --version
docker compose version
free -h
sysctl vm.max_map_count
