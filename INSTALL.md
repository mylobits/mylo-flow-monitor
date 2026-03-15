# Install Guide

## Supported OS
- Debian 12+
- Ubuntu 22.04+

## Prerequisites
- Root/sudo access
- Internet access for package install
- NetFlow v9 exporter reachable from server
- GeoLite2 City DB file (optional but recommended for geo enrichment)

## Step-by-Step Install
1. Clone repository and enter folder.
2. Run installer:
```bash
sudo bash scripts/install_linux.sh
```
3. Edit runtime env if needed:
```bash
sudo nano /opt/mylo-flow-monitor/.env
```
4. Add GeoIP DB:
```bash
sudo mkdir -p /opt/mylo-flow-monitor/geoip
# place GeoLite2-City.mmdb there
```
5. Restart service:
```bash
sudo systemctl restart mylo-flow-monitor.service
```

## Service Startup
```bash
sudo systemctl status mylo-flow-monitor.service
sudo journalctl -u mylo-flow-monitor.service -f
```

## Health Check
```bash
bash /opt/mylo-flow-monitor/scripts/healthcheck.sh
```

## Uninstall
```bash
sudo bash scripts/uninstall_linux.sh
# Optional full cleanup:
# sudo MYLO_REMOVE_DATA=1 bash scripts/uninstall_linux.sh
```

## Troubleshooting
- Service not active:
  - Check `journalctl -u mylo-flow-monitor.service -n 200 --no-pager`
- GeoIP errors:
  - Verify `MYLO_GEOIP_PATH` and file permissions.
- No flows visible:
  - Confirm exporter sends NetFlow v9 to UDP `MYLO_NETFLOW_PORT`.
  - Verify firewall/NAT path.
- UI loads but diagram empty:
  - Check `/api/flows?after_id=0&limit=10` returns records.
