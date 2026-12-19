#!/usr/bin/env bash
# Lardhost Remote panel - update to groups + per-device passwords
set -euo pipefail
S="$(cd "$(dirname "$0")" && pwd)"

# 1) code
install -m 644 "$S/app.py"  /opt/lardhost-panel/app.py
install -m 644 "$S/page.html" /opt/lardhost-panel/page.html
install -m 644 "$S/app.py"  /root/lardhost-panel/app.py
install -m 644 "$S/page.html" /root/lardhost-panel/page.html
install -m 755 "$S/install.sh" /root/lardhost-panel/install.sh 2>/dev/null || true
install -m 755 "$S/update.sh"  /root/lardhost-panel/update.sh  2>/dev/null || true

# 2) enroll token (secret shared with the client build) - generated once, kept on the server
ENVF=/opt/lardhost-panel/enroll.env
if [ ! -f "$ENVF" ]; then
  echo "PANEL_ENROLL_TOKEN=$(openssl rand -hex 24)" > "$ENVF"
  chmod 600 "$ENVF"
fi

# 3) service unit (locked down) + the token file
cat > /etc/systemd/system/lardhost-panel.service <<'EOF'
[Unit]
Description=Lardhost Remote private device panel
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/lardhost-panel/app.py
Environment=PANEL_DB=/var/lib/lardhost-panel/panel.db
EnvironmentFile=/opt/lardhost-panel/enroll.env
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
ReadOnlyPaths=/opt/lardhost-panel/enroll.env

[Install]
WantedBy=multi-user.target
EOF
# DynamicUser needs to read the token file:
chmod 644 "$ENVF"

systemctl daemon-reload
systemctl restart lardhost-panel
sleep 2
echo "service: $(systemctl is-active lardhost-panel)"
U=https://remote.lardhost.ca
echo "panel: $(curl -s -o /dev/null -w '%{http_code}' $U/_admin/) (expect 401)"
echo "device endpoint: $(curl -s -X POST -d '{}' $U/api/heartbeat)"
echo "enroll guard: $(curl -s -o /dev/null -w '%{http_code}' -X POST -d '{"id":"test123","token":"x"}' $U/api/enroll) (expect 403)"
echo "==> UPDATED"
