#!/usr/bin/env bash
set -euo pipefail

# Reference Proxmox provisioning notes for reproducing the secops-agent-lab VM layout.
# Replace placeholder variables before running on your Proxmox cluster.
cat <<'EOF'
Target VM Layout (Proxmox VE):
  VM 120  secops-core         4 vCPU, 10 GiB RAM, 80G disk  (Ubuntu 24.04 cloud image)
  VM 121  lab-legacy-centos7  1 vCPU, 768 MiB RAM, 12G disk (CentOS 7 GenericCloud)
  VM 122  lab-app-rocky9      1 vCPU, 768 MiB RAM, 15G disk (Rocky 9 GenericCloud)
  VM 123  lab-db-ubuntu22     1 vCPU, 768 MiB RAM, 15G disk (Ubuntu 22.04 cloud image)
  VM 124  lab-legacy-win10    2 vCPU, 3 GiB RAM, 40G disk   (Win10 LTSC 2021 Eval + virtio-win)
EOF
