# Read-only check of this PC. Changes nothing.
# Prints PASS or FAIL for each item, with the fix for anything that fails.
# Run: powershell -ExecutionPolicy Bypass -File scripts\preflight.ps1

$agentDir = "C:\Program Files (x86)\ossec-agent"
$vmrun    = "C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe"
$failed   = 0

function Write-Check([string]$Name, [bool]$Ok, [string]$Detail, [string]$Fix) {
    if ($Ok) {
        Write-Host ("PASS  {0,-16} {1}" -f $Name, $Detail) -ForegroundColor Green
    } else {
        Write-Host ("FAIL  {0,-16} {1}" -f $Name, $Detail) -ForegroundColor Red
        Write-Host ("      Fix: {0}" -f $Fix) -ForegroundColor Yellow
        $script:failed++
    }
}

function Test-Tool([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

# --- Tools and disk space ---
foreach ($tool in @(
    @{ Name = "py";     Fix = "Install Python from python.org" },
    @{ Name = "git";    Fix = "winget install --id Git.Git -e" },
    @{ Name = "winget"; Fix = "Install 'App Installer' from the Microsoft Store" }
)) {
    if (Test-Tool $tool.Name) {
        $version = & $tool.Name --version
        Write-Check $tool.Name ($LASTEXITCODE -eq 0) "$version" $tool.Fix
    } else {
        Write-Check $tool.Name $false "not found" $tool.Fix
    }
}

$freeGb = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
Write-Check "disk C:" ($freeGb -ge 6) "$freeGb GB free" "Free up space until C: has at least 6 GB"

# --- Where Wazuh is ---
$containers = @()
if (Test-Tool "docker") {
    $containers = @(docker ps --format "{{.Names}} ({{.Image}})" | Where-Object { $_ -match "wazuh[.\-]manager" })
}
$vms = @()
if (Test-Path $vmrun) {
    $vms = @(& $vmrun list | Select-Object -Skip 1)
}
if ($containers.Count -gt 0) {
    Write-Check "wazuh location" $true "Docker: $($containers -join ', ')" ""
} else {
    Write-Check "wazuh location" $false "no manager container; running VMs: $($vms.Count) $($vms -join ', ')" `
        "Open Docker Desktop (or start the Wazuh VM), wait a minute, run this again"
}

# --- Wazuh agent ---
$service = Get-Service WazuhSvc -ErrorAction SilentlyContinue
$running = [bool]($service -and $service.Status -eq "Running")
Write-Check "agent service" $running "WazuhSvc running: $running" "In an administrator PowerShell: Start-Service WazuhSvc"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if ($isAdmin -and (Test-Path "$agentDir\ossec.conf")) {
    $address = (Select-String -Path "$agentDir\ossec.conf" -Pattern "<address>(.+?)</address>").Matches |
        ForEach-Object { $_.Groups[1].Value }
    Write-Host "INFO  manager address in ossec.conf: $($address -join ', ')"
    $lastState = Select-String -Path "$agentDir\ossec.log" -Pattern "Connected to the server|Server unavailable|Unable to connect" |
        Select-Object -Last 1
    Write-Host "INFO  last connection line in ossec.log: $($lastState.Line)"
} else {
    Write-Host "INFO  not run as administrator, so ossec.conf and ossec.log were not read"
}

# The agent keeps one TCP connection open to the manager on port 1514.
$connection = Get-NetTCPConnection -RemotePort 1514 -State Established -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($connection) {
    Write-Check "agent connection" $true "connected to $($connection.RemoteAddress):1514" ""
} else {
    Write-Check "agent connection" $false "no open connection to port 1514" "Start the Wazuh manager, then check the agent service"
}

Write-Host ""
if ($failed -eq 0) {
    Write-Host "All checks passed." -ForegroundColor Green
    exit 0
}
Write-Host "$failed check(s) failed." -ForegroundColor Red
exit 1
