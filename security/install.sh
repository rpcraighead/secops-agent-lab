#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ "$(uname -sm)" == "Linux x86_64" ]] || exit 2
: "${SECURITY_HOME:?Choose an empty directory outside the repository}"
mkdir -p "$SECURITY_HOME"
root=$(cd "$SECURITY_HOME" && pwd -P)
[[ ! -e "$root/venv" ]] || { echo "Use a fresh tool directory" >&2; exit 2; }
trap 'echo "Scanner installation failed" >&2; exit 2' ERR
python3.12 -I -m venv "$root/venv"
"$root/venv/bin/python" -I -m pip --isolated install -q --disable-pip-version-check --no-cache-dir \
  --only-binary=:all: --index-url https://pypi.org/simple --require-hashes -r requirements.lock
"$root/venv/bin/python" -I -m pip check
cd "$root"
base=https://github.com/gitleaks/gitleaks/releases/download/v8.30.1
archive=gitleaks_8.30.1_linux_x64.tar.gz
sums=gitleaks_8.30.1_checksums.txt
for name in "$sums" "$archive"; do
  curl -q --proto '=https' --proto-redir '=https' --retry 2 -fsSL "$base/$name" -o "$name"
done
echo "061476c21adaf5441516f96f185c1a4706a83cd6329b9b38762271b3d4a52fae  $sums" | sha256sum -c -
echo "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  $archive" | sha256sum -c -
grep "  $archive$" "$sums" | sha256sum -c -
tar -xzf "$archive" -C venv/bin gitleaks
echo "Add the isolated venv/bin to PATH before running hooks."
