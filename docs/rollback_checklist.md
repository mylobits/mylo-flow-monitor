# Rollback Checklist

If an iteration breaks runtime/UI:

1. Verify service state:
```bash
systemctl is-active mylo-flow-monitor.service
```
2. Inspect recent logs:
```bash
journalctl -u mylo-flow-monitor.service -n 120 --no-pager
```
3. Restore known-good files from backup/artifact.
4. Restart service:
```bash
sudo systemctl restart mylo-flow-monitor.service
```
5. Re-run health checks:
```bash
bash scripts/healthcheck.sh
```

Rollback success criteria:
- Service is `active`
- Core endpoints return HTTP 200
- Dashboard loads without JS errors
