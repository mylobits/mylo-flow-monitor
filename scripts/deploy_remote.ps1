param(
  [string]$ServerHost = $env:MYLO_DEPLOY_HOST,
  [string]$User = $env:MYLO_DEPLOY_USER,
  [string]$RemoteDir = $(if ($env:MYLO_DEPLOY_DIR) { $env:MYLO_DEPLOY_DIR } else { '/opt/mylo-flow-monitor' }),
  [switch]$RestartService,
  [string]$ServiceName = $(if ($env:MYLO_SERVICE_NAME) { $env:MYLO_SERVICE_NAME } else { 'mylo-flow-monitor.service' })
)

$ErrorActionPreference = 'Stop'

if (-not $ServerHost -or -not $User) {
  throw 'Missing deploy target. Set -ServerHost and -User (or env MYLO_DEPLOY_HOST/MYLO_DEPLOY_USER).'
}

Write-Host "Deploying to $User@${ServerHost}:$RemoteDir ..."
ssh "$User@$ServerHost" "mkdir -p '$RemoteDir/templates' '$RemoteDir/mylo_app' '$RemoteDir/static' '$RemoteDir/scripts' '$RemoteDir/tests' '$RemoteDir/docs'"
scp app.py "$User@${ServerHost}:$RemoteDir/app.py"
scp storage.py "$User@${ServerHost}:$RemoteDir/storage.py"
scp netflow_v9.py "$User@${ServerHost}:$RemoteDir/netflow_v9.py"
scp requirements.txt "$User@${ServerHost}:$RemoteDir/requirements.txt"
scp templates/index.html "$User@${ServerHost}:$RemoteDir/templates/index.html"
scp -r mylo_app static scripts tests docs "$User@${ServerHost}:$RemoteDir/"

if ($RestartService) {
  Write-Host "Restarting $ServiceName ..."
  ssh "$User@$ServerHost" "sudo systemctl restart $ServiceName"
  ssh "$User@$ServerHost" "sleep 2; systemctl is-active $ServiceName"
}

Write-Host 'Deploy complete.'
