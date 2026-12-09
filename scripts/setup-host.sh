#!/usr/bin/env bash
# Reproducible host dependency installer for Ubuntu 22.04 / 24.04 (x86_64/arm64).
set -euo pipefail

ARCH="$(uname -m)"
FC_VERSION="${FC_VERSION:-v1.18.0}"

echo "[1/4] Installing base Linux sandbox, tracing, and Python analysis packages..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
  bubblewrap strace iproute2 iptables util-linux e2fsprogs squashfs-tools \
  jq curl wget gnupg ca-certificates \
  python3 python3-matplotlib python3-numpy python3-scipy

echo "[2/4] Installing gVisor (runsc) from official Google Cloud APT repository..."
if ! command -v runsc >/dev/null 2>&1; then
  curl -fsSL "https://gvisor.dev/archive.key" | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    | sudo tee /etc/apt/sources.list.d/gvisor.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq runsc
fi

echo "[3/4] Installing Firecracker ${FC_VERSION} + Jailer..."
if ! command -v firecracker >/dev/null 2>&1; then
  TMPD="$(mktemp -d)"
  trap 'rm -rf "$TMPD"' EXIT
  curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz" -o "${TMPD}/fc.tgz"
  tar -xzf "${TMPD}/fc.tgz" -C "${TMPD}"
  sudo install -m 0755 "${TMPD}/release-${FC_VERSION}-${ARCH}/firecracker-${FC_VERSION}-${ARCH}" /usr/local/bin/firecracker
  sudo install -m 0755 "${TMPD}/release-${FC_VERSION}-${ARCH}/jailer-${FC_VERSION}-${ARCH}" /usr/local/bin/jailer
fi

echo "[4/4] Verifying installed runtimes..."
bwrap --version
runsc --version | head -n 2
firecracker --version | head -n 1
jailer --version | head -n 1
echo "Host setup complete."
