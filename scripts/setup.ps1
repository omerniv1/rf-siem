# Sets up rf-siem in a new home, from start to finish. Safe to run again.
# Before: plug in one board, open Docker Desktop with Wazuh in it, and close the bridge.
# Run: powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
#
# -SkipWazuh   only the board and the live view, no alerts
param(
    [switch]$SkipWazuh
)

$repo   = Split-Path $PSScriptRoot -Parent
$python = Join-Path $repo ".venv\Scripts\python.exe"

function Stop-Setup([string]$Why) {
    Write-Host "SETUP STOPPED: $Why" -ForegroundColor Red
    exit 1
}
function Invoke-Script([string]$Name, [string[]]$Arguments) {
    powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $Name) @Arguments
    if ($LASTEXITCODE -ne 0) { Stop-Setup "$Name did not finish, see the message above" }
}

# --- Checks before any change ---
$routes = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.NextHop -ne "0.0.0.0" } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric })
if ($routes.Count -eq 0) { Stop-Setup "this PC is not connected to the home network" }
$router = $routes[0].NextHop
if (-not $SkipWazuh) {
    $managers = @(docker ps --format "{{.Image}}" | Where-Object { $_ -match "wazuh/wazuh-manager" })
    if ($managers.Count -ne 1) { Stop-Setup "Wazuh is not running. Open Docker Desktop and wait, or add -SkipWazuh" }
}
if (Test-Path (Join-Path $repo "host\config.json")) {
    Write-Host "This PC is already set up for a home. Going on replaces its details and starts a new device list."
    if ((Read-Host "Type yes to go on") -ne "yes") { Stop-Setup "nothing was changed" }
}

# --- Board and private files ---
Write-Host "`n1/4 Tools (the first time downloads about 1.3 GB)" -ForegroundColor Cyan
Invoke-Script "setup-board-tools.ps1" @()
Write-Host "`n2/4 Sniffer firmware" -ForegroundColor Cyan
Invoke-Script "flash.ps1" @("sniffer")
Start-Sleep 3    # the board restarts
Write-Host "`n3/4 Your Wi-Fi" -ForegroundColor Cyan
& $python (Join-Path $repo "host\setup_home.py") --router $router
if ($LASTEXITCODE -ne 0) { Stop-Setup "your Wi-Fi details were not saved" }

# --- Wazuh ---
if (-not $SkipWazuh) {
    Write-Host "`n4/4 Wazuh alerts. Windows asks for permission and opens a second window." -ForegroundColor Cyan
    $install = Join-Path $PSScriptRoot "install-wazuh.ps1"
    $window = Start-Process powershell -Verb RunAs -Wait -PassThru `
        -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$install`" -Pause"
    if (-not $window -or $window.ExitCode -ne 0) { Stop-Setup "the Wazuh part did not finish" }
    Invoke-Script "selftest.ps1" @()
}

Write-Host "`nDONE. Start the bridge with:" -ForegroundColor Green
Write-Host "  .venv\Scripts\python.exe host\bridge.py"
Write-Host "It learns your devices for 7 days. Then check the list with:"
Write-Host "  .venv\Scripts\python.exe host\devices.py list"
Write-Host "For motion sensing, load the other firmware: scripts\flash.ps1 motion"
