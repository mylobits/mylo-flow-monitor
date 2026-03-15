param(
  [string]$ServerHost = $env:MYLO_DEPLOY_HOST,
  [string]$User = $env:MYLO_DEPLOY_USER,
  [string]$ServiceName = $(if ($env:MYLO_SERVICE_NAME) { $env:MYLO_SERVICE_NAME } else { 'mylo-flow-monitor.service' }),
  [string]$BaseUrl = $(if ($env:MYLO_BASE_URL) { $env:MYLO_BASE_URL } else { 'http://127.0.0.1:5000' })
)

$ErrorActionPreference = 'Stop'

if (-not $ServerHost -or -not $User) {
  throw 'Missing smoke target. Set -ServerHost and -User (or env MYLO_DEPLOY_HOST/MYLO_DEPLOY_USER).'
}

Write-Host "Checking service status on $User@$ServerHost ..."
$status = ssh "$User@$ServerHost" "systemctl is-active $ServiceName"
Write-Host "service_status=$status"
if ($status.Trim() -ne 'active') {
  throw "Service $ServiceName is not active"
}

$checks = @(
  '/api/timeline',
  '/api/flows?after_id=0&limit=10',
  '/api/analytics/summary?window_sec=300&limit=10',
  '/api/app-settings',
  '/api/debug/netflow/recent?limit=5',
  '/api/debug/netflow/interfaces',
  '/api/topology/node-overrides?limit=10',
  '/static/js/app-init.js',
  '/static/js/modules/state.js',
  '/static/js/modules/ui.js',
  '/static/js/modules/replay.js',
  '/static/js/modules/agent.js',
  '/static/js/modules/analytics.js',
  '/static/js/modules/socket.js',
  '/static/css/dashboard.css',
  '/static/js/dashboard.js'
)

foreach ($path in $checks) {
  $ok = $false
  $lastCode = '000'
  for ($i = 1; $i -le 4; $i++) {
    $code = ssh "$User@$ServerHost" "curl -s -m 8 -o /dev/null -w '%{http_code}' '$BaseUrl$path'"
    $lastCode = $code.Trim()
    Write-Host "$path -> $lastCode (try $i/4)"
    if ($lastCode -eq '200') {
      $ok = $true
      break
    }
    Start-Sleep -Milliseconds 700
  }
  if (-not $ok) {
    throw "Smoke check failed for $path with status $lastCode after retries"
  }
}

Write-Host 'Remote smoke checks passed.'
