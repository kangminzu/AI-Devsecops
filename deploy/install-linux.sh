#!/bin/sh
# Install both services on one dedicated Linux node. Existing secrets survive upgrades.
set -eu
: "${1:?usage: install-linux.sh /path/to/runtime.squashfs EXPECTED_SHA256}"
: "${2:?runtime SHA256 required}"
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] || { echo "전용 Linux 노드에서 관리자로 실행하세요." >&2; exit 1; }
for tool in systemd-run systemctl sha256sum python3 openssl node npm; do command -v "$tool" >/dev/null; done
[ "$(systemctl --version | awk 'NR==1 {print $2}')" -ge 257 ] || { echo "systemd 257 이상이 필요합니다." >&2; exit 1; }
[ -f /sys/fs/cgroup/cgroup.controllers ] || { echo "cgroup v2가 필요합니다." >&2; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,12), "Python >=3.12 required"'
/usr/local/bin/trivy --version | grep -Fx 'Version: 0.76.2' >/dev/null
image=$(realpath "$1")
[ "$(sha256sum "$image" | cut -d' ' -f1)" = "$2" ] || { echo "런타임 해시 불일치" >&2; exit 1; }
[ "$(head -c4 "$image")" = hsqs ] || { echo "SquashFS 파일이 필요합니다." >&2; exit 1; }
deploy=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
src=${3:-"$deploy/.."}
[ -f "$src/pyproject.toml" ] || [ -f "$src" ] || { echo "세 번째 인수로 설치할 wheel을 지정하세요." >&2; exit 1; }
config=/etc/ai-devsecops
base=/opt/ai-devsecops
data=/var/lib/ai-devsecops
umask 077
if ! getent passwd ai-devsecops >/dev/null; then
    useradd --system --user-group --no-create-home --home-dir "$data" --shell /usr/sbin/nologin ai-devsecops
fi
for role in job probe; do
    uid=65532
    [ "$role" != probe ] || uid=65531
    name="ai-devsecops-$role"
    if ! getent group "$uid" >/dev/null; then groupadd --gid "$uid" "$name"; fi
    [ "$(getent group "$uid" | cut -d: -f1)" = "$name" ] || { echo "Reserved GID $uid is occupied" >&2; exit 1; }
    if ! getent passwd "$uid" >/dev/null; then
        useradd --uid "$uid" --gid "$uid" --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$name"
    fi
    [ "$(getent passwd "$uid" | cut -d: -f1)" = "$name" ] || { echo "Reserved UID $uid is occupied" >&2; exit 1; }
done
install -d -m 0755 "$base" "$base/runtimes"
install -d -m 0700 "$config"
install -d -o ai-devsecops -g ai-devsecops -m 2770 "$data"
runtime="$base/runtimes/$2.squashfs"
if [ ! -e "$runtime" ]; then
    stage=$(mktemp "$base/runtimes/.image-XXXXXXXX")
    trap 'rm -f -- "$stage"' EXIT
    cp -- "$image" "$stage"
    [ "$(sha256sum "$stage" | cut -d' ' -f1)" = "$2" ]
    chmod 0444 "$stage"
    mv -T "$stage" "$runtime"
fi
[ "$(sha256sum "$runtime" | cut -d' ' -f1)" = "$2" ]
if [ ! -s "$config/token" ]; then openssl rand -hex 32 > "$config/token"; fi
token=$(cat "$config/token")
# Stop consumers before changing an importable package; keep the Worker alive
# while the queue asks its current attempt to cancel and waits for cleanup.
for role in web queue worker; do
    if systemctl cat "ai-devsecops-$role.service" >/dev/null 2>&1; then
        systemctl stop "ai-devsecops-$role.service"
    fi
done
# The web service and its venv must be readable by the unprivileged service account.
(umask 022; python3 -m venv "$base/venv"; "$base/venv/bin/python" -m pip install --upgrade --force-reinstall "$src")
# Initialize shared state as the web account before the root Worker can create it.
runuser -u ai-devsecops -- "$base/venv/bin/python" -c 'from pathlib import Path; from ai_devsecops.service import Runs; r=Runs(Path("/var/lib/ai-devsecops")); [(r.root / d).mkdir(exist_ok=True) for d in ("objects", "run-locks", "resolved", "npm-cache")]'
for role in web worker; do
    file=$(mktemp "$config/.$role-XXXXXXXX")
    {
        echo "AI_DEVSECOPS_DATA_DIR=$data"
        echo "AI_DEVSECOPS_WORKER_TOKEN=$token"
        echo "AI_DEVSECOPS_RUNTIME_SHA256=$2"
        if [ "$role" = worker ]; then
            echo "AI_DEVSECOPS_RUNTIME_IMAGE=$runtime"
        else
            echo "AI_DEVSECOPS_WORKER_URL=http://127.0.0.1:8767"
        fi
    } > "$file"
    mv -T "$file" "$config/$role.env"
    install -m 0644 "$deploy/ai-devsecops-$role.service" "/etc/systemd/system/ai-devsecops-$role.service"
done
install -m 0644 "$deploy/ai-devsecops-queue.service" /etc/systemd/system/ai-devsecops-queue.service
# First startup prepares the scanner DB. A restored run must keep its recorded DB.
if [ ! -e "$data/trivy/db/trivy.db" ]; then
    runuser -u ai-devsecops -- env AI_DEVSECOPS_DATA_DIR="$data" AI_DEVSECOPS_TRIVY_BIN=/usr/local/bin/trivy "$base/venv/bin/ai-devsecops" prepare-db
fi
systemctl daemon-reload
systemctl enable ai-devsecops-worker.service ai-devsecops-queue.service ai-devsecops-web.service
systemctl restart ai-devsecops-worker.service ai-devsecops-queue.service ai-devsecops-web.service
systemctl is-active ai-devsecops-worker.service ai-devsecops-queue.service ai-devsecops-web.service
