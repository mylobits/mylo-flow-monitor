#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${MYLO_APP_DIR:-/opt/mylo-flow-monitor}"
APP_USER="${MYLO_APP_USER:-mylo}"
APP_GROUP="${MYLO_APP_GROUP:-mylo}"
SERVICE_NAME="${MYLO_SERVICE_NAME:-mylo-flow-monitor.service}"
SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root (sudo)."
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip curl ca-certificates rsync

if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$APP_USER"
fi

install -d -m 0755 "$APP_DIR"
install -d -m 0755 "$APP_DIR/logs"
install -d -m 0755 "$APP_DIR/geoip"

rsync -a --delete \
  --exclude '.git/' \
  --exclude '.venv/' \
  --exclude '__pycache__/' \
  --exclude '*.pyc' \
  --exclude '*.db' \
  --exclude '*.sqlite*' \
  --exclude 'logs/' \
  "$SOURCE_DIR/" "$APP_DIR/"

python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

[[ -f "$APP_DIR/.env" ]] || cp "$APP_DIR/.env.example" "$APP_DIR/.env"
[[ -f "$APP_DIR/app_settings.json" ]] || cp "$APP_DIR/app_settings.example.json" "$APP_DIR/app_settings.json"
[[ -f "$APP_DIR/alerts_rules.json" ]] || cp "$APP_DIR/alerts_rules.example.json" "$APP_DIR/alerts_rules.json"
[[ -f "$APP_DIR/alert_setup.json" ]] || cp "$APP_DIR/alert_setup.example.json" "$APP_DIR/alert_setup.json"
[[ -f "$APP_DIR/webhook_config.json" ]] || cp "$APP_DIR/webhook_config.example.json" "$APP_DIR/webhook_config.json"
[[ -f "$APP_DIR/threat_intel_config.json" ]] || cp "$APP_DIR/threat_intel_config.example.json" "$APP_DIR/threat_intel_config.json"
[[ -f "$APP_DIR/mcp_config.json" ]] || cp "$APP_DIR/mcp_config.example.json" "$APP_DIR/mcp_config.json"

chown -R "$APP_USER":"$APP_GROUP" "$APP_DIR"

"$APP_DIR/.venv/bin/python" -c "import storage; storage.init_db(); print('database initialized')"

cat >/etc/systemd/system/$SERVICE_NAME <<EOF
[Unit]
Description=Mylo Flow Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$APP_USER
Group=$APP_GROUP
WorkingDirectory=$APP_DIR
EnvironmentFile=-$APP_DIR/.env
ExecStart=$APP_DIR/.venv/bin/python app.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"

echo ""
echo "Install complete."
echo "Service: $SERVICE_NAME"
echo "Check status: sudo systemctl status $SERVICE_NAME"
echo "Health check: $APP_DIR/scripts/healthcheck.sh"
echo "Open: http://<server-ip>:5000"
