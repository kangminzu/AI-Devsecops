#!/bin/sh
# Quiesce API and consumer before the Worker; cancellation can finish cleanup.
set -eu
: "${1:?usage: backup-linux.sh /new/backup.tar.gz}"
[ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ]
web=$(systemctl is-active ai-devsecops-web.service || true)
worker=$(systemctl is-active ai-devsecops-worker.service || true)
queue=$(systemctl is-active ai-devsecops-queue.service || true)
restart() {
    [ "$worker" != active ] || systemctl start ai-devsecops-worker.service
    [ "$queue" != active ] || systemctl start ai-devsecops-queue.service
    [ "$web" != active ] || systemctl start ai-devsecops-web.service
}
trap restart EXIT
systemctl stop ai-devsecops-web.service
[ "$queue" != active ] || systemctl stop ai-devsecops-queue.service
systemctl stop ai-devsecops-worker.service
/opt/ai-devsecops/venv/bin/python -I -m ai_devsecops.maintenance backup /var/lib/ai-devsecops "$1"
