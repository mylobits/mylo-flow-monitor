#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${MYLO_APP_DIR:-/opt/mylo-flow-monitor}"
SERVICE_NAME="${MYLO_SERVICE_NAME:-mylo-flow-monitor.service}"
REMOVE_DATA="${MYLO_REMOVE_DATA:-0}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root (sudo)."
  exit 1
fi

if systemctl list-unit-files | grep -q "^${SERVICE_NAME}"; then
  systemctl disable --now "$SERVICE_NAME" || true
  rm -f "/etc/systemd/system/$SERVICE_NAME"
  systemctl daemon-reload
fi

if [[ "$REMOVE_DATA" == "1" ]]; then
  rm -rf "$APP_DIR"
  echo "Removed app directory: $APP_DIR"
else
  echo "Service removed. App directory preserved: $APP_DIR"
  echo "Set MYLO_REMOVE_DATA=1 to remove all app files and database."
fi
