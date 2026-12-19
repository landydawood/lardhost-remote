#!/usr/bin/env bash
# Lardhost Remote private panel - installer (run as root on the VPS)
# 1) removes the old third-party panel (lejianwen rustdesk-api)
# 2) installs our own panel as a locked-down systemd service on 127.0.0.1:21114
# 3) removes the old /webclient2 route from nginx
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"

echo "==> Removing old third-party panel"
systemctl disable --now lardhost-remote-api 2>/dev/null || true
rm -f /etc/systemd/system/lardhost-remote-api.service
rm -rf /opt/lardhost-api

echo "==> Installing Lardhost panel"
install -d -m 755 /opt/lardhost-panel
install -m 644 "$SRC/app.py" /opt/lardhost-panel/app.py
install -m 644 "$SRC/page.html" /opt/lardhost-panel/page.html
cat > /etc/systemd/system/lardhost-panel.service <<'EOF'
[Unit]
Description=Lardhost Remote private device panel
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/lardhost-panel/app.py
Environment=PANEL_DB=/var/lib/lardhost-panel/panel.db
DynamicUser=yes
StateDirectory=lardhost-panel
Restart=always
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
IPAddressDeny=any
IPAddressAllow=localhost
MemoryMax=128M

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now lardhost-panel
sleep 2

echo "==> Updating nginx"
F=/etc/nginx/sites-enabled/remote.lardhost.ca.conf
cp "$F" /root/remote.lardhost.ca.conf.bak4
python3 - "$F" <<'PY'
import re, sys
p = sys.argv[1]
t = open(p).read()
t = re.sub(r"\n\s*location \^~ /webclient2/ \{[^}]*\}", "", t)
open(p, "w").write(t)
PY
nginx -t 2>&1 | tail -1
systemctl reload nginx
sleep 1

echo "==> Checks"
echo "service: $(systemctl is-active lardhost-panel)"
echo "old panel removed: $([ -d /opt/lardhost-api ] && echo NO || echo yes)"
U=https://remote.lardhost.ca
echo "panel needs password: $(curl -s -o /dev/null -w '%{http_code}' $U/_admin/)  (expect 401)"
echo "device endpoint: $(curl -s -X POST -d '{}' $U/api/heartbeat)  (expect {})"
echo "==> DONE"
