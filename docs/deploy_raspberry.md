# Deploy to Remote Linux Host (PowerShell)

This script is optional and intended for maintainers deploying from Windows to a remote Linux host.

## Parameters
- `-ServerHost` (or env `MYLO_DEPLOY_HOST`)
- `-User` (or env `MYLO_DEPLOY_USER`)
- `-RemoteDir` (default `/opt/mylo-flow-monitor`)
- `-RestartService`
- `-ServiceName` (default `mylo-flow-monitor.service`)

## Example
```powershell
$env:MYLO_DEPLOY_HOST = "your-server.example"
$env:MYLO_DEPLOY_USER = "deployuser"
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/deploy_remote.ps1 -RestartService
```

## Remote Smoke Validation
```powershell
$env:MYLO_DEPLOY_HOST = "your-server.example"
$env:MYLO_DEPLOY_USER = "deployuser"
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/smoke_remote.ps1
```
