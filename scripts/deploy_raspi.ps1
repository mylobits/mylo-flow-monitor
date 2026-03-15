param(
  [string]$ServerHost = $env:MYLO_DEPLOY_HOST,
  [string]$User = $env:MYLO_DEPLOY_USER,
  [string]$RemoteDir = $(if ($env:MYLO_DEPLOY_DIR) { $env:MYLO_DEPLOY_DIR } else { '/opt/mylo-flow-monitor' }),
  [switch]$RestartService,
  [string]$ServiceName = $(if ($env:MYLO_SERVICE_NAME) { $env:MYLO_SERVICE_NAME } else { 'mylo-flow-monitor.service' })
)

Write-Host 'deploy_raspi.ps1 is deprecated. Forwarding to deploy_remote.ps1 ...'
& "$PSScriptRoot/deploy_remote.ps1" -ServerHost $ServerHost -User $User -RemoteDir $RemoteDir -RestartService:$RestartService -ServiceName $ServiceName
