#!/bin/sh
# Dedicated single-node installation only. Never flush unrelated nft tables.
set -eu
[ "$(id -u)" = 0 ]
command -v nft >/dev/null
deploy=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
app_uid=$(id -u ai-devsecops)
install -m 0644 "$deploy/ai-devsecops-egress.service" /etc/systemd/system/ai-devsecops-egress.service
for role in web queue worker; do
    install -d -m 0755 "/etc/systemd/system/ai-devsecops-$role.service.d"
    cat > "/etc/systemd/system/ai-devsecops-$role.service.d/egress.conf" <<'EOF'
[Unit]
Requires=ai-devsecops-firewall.service ai-devsecops-egress.service
After=ai-devsecops-firewall.service ai-devsecops-egress.service
EOF
done
install -d -m 0755 /etc/systemd/system/ai-devsecops-worker.service.d
cat > /etc/systemd/system/ai-devsecops-worker.service.d/network.conf <<'EOF'
[Service]
IPAddressDeny=any
IPAddressAllow=localhost
EOF
install -d -m 0755 /etc/nftables.d
cat > /etc/nftables.d/ai-devsecops.nft <<EOF
table inet ai_devsecops {
 chain output {
  type filter hook output priority 0; policy accept;
  meta skuid { $app_uid, 65532, 65531 } ct state established,related accept
  meta skuid $app_uid ip daddr 127.0.0.1 tcp dport { 8767, 8889 } accept
  meta skuid 65532 ip daddr 127.0.0.1 tcp dport 8889 accept
  meta skuid { $app_uid, 65532, 65531 } reject
 }
}
EOF
cat > /etc/systemd/system/ai-devsecops-firewall.service <<'EOF'
[Unit]
Description=AI-DevSecOps per-UID egress policy
Before=ai-devsecops-web.service ai-devsecops-queue.service ai-devsecops-worker.service
After=network.target
[Service]
Type=oneshot
ExecStart=/bin/sh -c '/usr/sbin/nft list table inet ai_devsecops >/dev/null 2>&1 && /usr/sbin/nft delete table inet ai_devsecops; /usr/sbin/nft -f /etc/nftables.d/ai-devsecops.nft'
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now ai-devsecops-firewall.service ai-devsecops-egress.service
systemctl restart ai-devsecops-firewall.service
systemctl restart ai-devsecops-worker.service
