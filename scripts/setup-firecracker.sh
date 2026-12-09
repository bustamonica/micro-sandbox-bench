#!/usr/bin/env bash
# Provisions Firecracker kernel, minimal Alpine+Python3 ext4 rootfs with a vsock
# code-execution agent (/sbin/sandbox-init), and optional base snapshot on any
# Linux host exposing /dev/kvm (e.g., bare metal or nested-virtualization VM).
set -euo pipefail

OUT_DIR="${MSB_FC_DIR:-/var/lib/micro-sandbox-bench}"
ARCH="$(uname -m)"
KERNEL_URL="${KERNEL_URL:-https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.11/${ARCH}/vmlinux-5.10.225}"
ALPINE_VER="3.20"
ALPINE_MINIROOT="https://dl-cdn.alpinelinux.org/alpine/v${ALPINE_VER}/releases/${ARCH}/alpine-minirootfs-${ALPINE_VER}.3-${ARCH}.tar.gz"

if [[ ! -e /dev/kvm ]]; then
  echo "ERROR: /dev/kvm not found. Enable KVM hardware virtualization or run on a metal/nested-virt instance." >&2
  exit 1
fi

sudo mkdir -p "${OUT_DIR}"

echo "[1/3] Downloading Firecracker guest kernel -> ${OUT_DIR}/vmlinux"
if [[ ! -f "${OUT_DIR}/vmlinux" ]]; then
  sudo curl -fsSL "${KERNEL_URL}" -o "${OUT_DIR}/vmlinux"
fi

echo "[2/3] Building minimal Alpine + Python 3 ext4 rootfs -> ${OUT_DIR}/rootfs.ext4"
WORK="$(mktemp -d)"
trap 'sudo umount "${WORK}/mnt" 2>/dev/null || true; rm -rf "${WORK}"' EXIT

dd if=/dev/zero of="${WORK}/rootfs.ext4" bs=1M count=256 status=none
mkfs.ext4 -q -F "${WORK}/rootfs.ext4"
mkdir -p "${WORK}/mnt"
sudo mount -o loop "${WORK}/rootfs.ext4" "${WORK}/mnt"

curl -fsSL "${ALPINE_MINIROOT}" | sudo tar -xz -C "${WORK}/mnt"
sudo cp /etc/resolv.conf "${WORK}/mnt/etc/resolv.conf"
sudo chroot "${WORK}/mnt" /sbin/apk add --no-cache python3 >/dev/null

# Install minimal AF_VSOCK guest agent listening on CID_ANY:5000.
sudo tee "${WORK}/mnt/sbin/sandbox-init" >/dev/null <<'PYAGENT'
#!/usr/bin/python3
import json, os, socket, subprocess, sys

def mount_basics():
    os.makedirs("/proc", exist_ok=True)
    os.makedirs("/tmp", exist_ok=True)
    subprocess.run(["/bin/mount", "-t", "proc", "proc", "/proc"], check=False)
    subprocess.run(["/bin/mount", "-t", "tmpfs", "tmpfs", "/tmp"], check=False)

def main():
    mount_basics()
    srv = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((socket.VMADDR_CID_ANY, 5000))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        try:
            line = conn.makefile("r").readline()
            req = json.loads(line)
            env = os.environ.copy()
            for kv in req.get("env") or []:
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    env[k] = v
            p = subprocess.run(req["command"], env=env, capture_output=True, text=True)
            resp = json.dumps({"stdout": p.stdout, "stderr": p.stderr, "exit_code": p.returncode}) + "\n"
            conn.sendall(resp.encode())
        except Exception as exc:
            conn.sendall((json.dumps({"stdout": "", "stderr": str(exc), "exit_code": 1}) + "\n").encode())
        finally:
            conn.close()

if __name__ == "__main__":
    main()
PYAGENT
sudo chmod +x "${WORK}/mnt/sbin/sandbox-init"
sudo umount "${WORK}/mnt"
sudo mv "${WORK}/rootfs.ext4" "${OUT_DIR}/rootfs.ext4"

echo "[3/3] Firecracker assets ready in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
echo ""
echo "Run live Firecracker benchmarks:"
echo "  ./bin/sandbox-bench bench --drivers firecracker-cold,firecracker-snapshot --workload python --runs 1000 --concurrency 16"
