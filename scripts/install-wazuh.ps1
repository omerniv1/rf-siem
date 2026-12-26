# Installs the rf-siem rules into Wazuh in Docker and tells the Windows agent to read the events.
# Safe to run twice. Needs an administrator PowerShell, except with -RenderOnly.
# Run: powershell -ExecutionPolicy Bypass -File scripts\install-wazuh.ps1
#
# -RenderOnly FILE   only write the finished rules to FILE, change nothing in Wazuh
# -Pause             wait for Enter at the end, for setup.ps1, which runs this in its own window
param(
    [string]$RenderOnly = "",
    [switch]$Pause
)

$repo       = Split-Path $PSScriptRoot -Parent
$configFile = Join-Path $repo "host\config.json"
$ruleName   = "rf_siem_rules.xml"
$remoteRule = "/var/ossec/etc/rules/$ruleName"
$agentConf  = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$agentLog   = "C:\Program Files (x86)\ossec-agent\ossec.log"
$eventFile  = "C:\ProgramData\rf-siem\events.json"
$backupDir  = "C:\ProgramData\rf-siem\backup\$(Get-Date -Format yyyyMMdd-HHmmss)"
$utf8       = New-Object System.Text.UTF8Encoding($false)
$latin1     = [Text.Encoding]::GetEncoding(28591)    # keeps every byte of ossec.conf as it is

function Stop-Install([string]$Why) {
    Write-Host "FAILED: $Why" -ForegroundColor Red
    if ($Pause) { Read-Host "Press Enter to close" }
    exit 1
}

# --- Finished rules: the template plus the private home network details ---
if (-not (Test-Path $configFile)) { Stop-Install "copy host\config.example.json to host\config.json and fill it in" }
$config = Get-Content $configFile -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $config.home_ssid) { Stop-Install "home_ssid is empty in host\config.json" }
$bssids = @($config.home_bssids | ForEach-Object { $_.ToLower() })
if ($bssids.Count -eq 0) { Stop-Install "home_bssids is empty in host\config.json" }
foreach ($bssid in $bssids) {
    if ($bssid -notmatch '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') { Stop-Install "not a BSSID in host\config.json: $bssid" }
}
$ssidPattern = [Security.SecurityElement]::Escape(($config.home_ssid -replace '([^\w ])', '\$1'))
$rules = [IO.File]::ReadAllText((Join-Path $repo "wazuh\$ruleName"))
$header = $rules.IndexOf("<group")    # the comment above it also mentions the two markers
$rules = $rules.Substring($header).Replace("@HOME_SSID@", $ssidPattern).Replace("@HOME_BSSIDS@", ($bssids -join "|"))
$rules = "<!-- rf-siem: written by install-wazuh.ps1, do not edit here -->`n" + $rules.Replace("`r`n", "`n")

if ($RenderOnly) {
    [IO.File]::WriteAllText($RenderOnly, $rules, $utf8)
    Write-Host "Wrote $RenderOnly. Wazuh was not touched."
    exit 0
}

# --- Checks before any change ---
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Stop-Install "open PowerShell with 'Run as administrator' and run this again" }
if (-not (Test-Path $agentConf)) { Stop-Install "no Wazuh agent found at $agentConf" }
$managers = @(docker ps --format "{{.Names}}|{{.Image}}" | Where-Object { $_ -match "wazuh/wazuh-manager" })
if ($managers.Count -ne 1) { Stop-Install "expected 1 running Wazuh manager container, found $($managers.Count)" }
$manager = $managers[0].Split("|")[0]
$taken = @(docker exec $manager sh -c "grep -rlE 'rule id=.1005[0-9][0-9]' /var/ossec/etc/rules /var/ossec/ruleset/rules" |
    Where-Object { $_ -ne $remoteRule })
if ($taken.Count -gt 0) { Stop-Install "rule IDs 100500-100599 are already used in $($taken -join ', ')" }

# --- Backup ---
New-Item -ItemType Directory -Force $backupDir | Out-Null
Copy-Item $agentConf (Join-Path $backupDir "ossec.conf")
docker cp "${manager}:/var/ossec/etc/rules" (Join-Path $backupDir "rules")
if ($LASTEXITCODE -ne 0) { Stop-Install "could not back up the manager rules, nothing was changed" }
$oldRule = Join-Path $backupDir "rules\$ruleName"
Write-Host "Backup: $backupDir"

# --- Rules: copy, test, and only then restart ---
$rendered = Join-Path $backupDir "new-$ruleName"
[IO.File]::WriteAllText($rendered, $rules, $utf8)

function Copy-Rule([string]$File) {
    docker cp $File "${manager}:$remoteRule"
    if ($LASTEXITCODE -ne 0) { Stop-Install "could not copy $File into $manager" }
    docker exec $manager sh -c "chown wazuh:wazuh $remoteRule && chmod 660 $remoteRule"
    if ($LASTEXITCODE -ne 0) { Stop-Install "could not set the owner of $remoteRule" }
}

Copy-Rule $rendered
docker exec $manager /var/ossec/bin/wazuh-analysisd -t
if ($LASTEXITCODE -ne 0) {
    if (Test-Path $oldRule) { Copy-Rule $oldRule } else { docker exec $manager rm $remoteRule }
    Stop-Install "Wazuh did not accept the rules. The old rules are back and nothing was restarted."
}
docker exec $manager /var/ossec/bin/wazuh-control restart
if ($LASTEXITCODE -ne 0) { Stop-Install "the rules are fine, but the manager did not restart" }

# --- Agent: add the event file once ---
$conf = [IO.File]::ReadAllText($agentConf, $latin1)
if ($conf.Contains($eventFile)) {
    Write-Host "The agent already reads $eventFile"
} else {
    $end = $conf.LastIndexOf("</ossec_config>")
    if ($end -lt 0) { Stop-Install "no </ossec_config> in $agentConf, the agent was not changed" }
    $block = [IO.File]::ReadAllText((Join-Path $repo "wazuh\agent-localfile.xml"))
    [IO.File]::WriteAllText($agentConf, $conf.Insert($end, $block), $latin1)
    Write-Host "Added $eventFile to the agent"
}
$logStart = (Get-Item $agentLog).Length
Restart-Service WazuhSvc

# --- Proof that the agent follows the file ---
$found = $false
for ($i = 0; $i -lt 30 -and -not $found; $i++) {
    Start-Sleep 1
    $stream = New-Object IO.FileStream($agentLog, "Open", "Read", "ReadWrite,Delete")
    if ($stream.Length -ge $logStart) { $stream.Position = $logStart }
    $reader = New-Object IO.StreamReader($stream)
    $found = $reader.ReadToEnd().Contains($eventFile)
    $reader.Close()
}
if (-not $found) { Stop-Install "the agent restarted, but its log does not mention $eventFile" }
Write-Host "INSTALLED. The agent is following $eventFile" -ForegroundColor Green
if ($Pause) { Read-Host "Press Enter to close" }
