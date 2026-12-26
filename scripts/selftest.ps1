# Sends made-up events (marked "sim": true) through the real agent and manager,
# then checks that each one raised exactly the alert it should. Transmits nothing over the air.
# Run after install-wazuh.ps1: powershell -ExecutionPolicy Bypass -File scripts\selftest.ps1

$repo      = Split-Path $PSScriptRoot -Parent
$eventFile = "C:\ProgramData\rf-siem\events.json"
$config    = Get-Content (Join-Path $repo "host\config.json") -Raw -Encoding UTF8 | ConvertFrom-Json
$run       = Get-Date -Format yyyyMMddHHmmss
$waitS     = 45

$managers = @(docker ps --format "{{.Names}}|{{.Image}}" | Where-Object { $_ -match "wazuh/wazuh-manager" })
if ($managers.Count -ne 1) {
    Write-Host "FAILED: expected 1 running Wazuh manager container, found $($managers.Count)" -ForegroundColor Red
    exit 1
}
$manager = $managers[0].Split("|")[0]

# 02:... addresses are never used by real hardware. A new one per run keeps runs apart.
$fake = "02:00:" + (($run.Substring(6) -split '(..)' | Where-Object { $_ }) -join ":")
$home1 = $config.home_bssids[0]

function New-Deauth([string]$Kind, [int]$Count) {
    return [ordered]@{ event = $Kind; bssid = $fake; src = $fake; dst = "ff:ff:ff:ff:ff:ff"; reason = 7
                       count = $Count; window_ms = 200; rssi = -50; ch = 6 }
}
function New-Beacon([string]$Ssid, [string]$Bssid, [bool]$Enc) {
    return [ordered]@{ event = "beacon"; bssid = $Bssid; ssid = $Ssid; hidden = $false; enc = $Enc; rssi = -50; ch = 6 }
}
function New-Motion([string]$State, [string]$Presence) {
    return [ordered]@{ event = "motion"; state = $State; score = 0.9; threshold = 0.3; home = $Presence }
}
function New-Device([bool]$Joined) {
    return [ordered]@{ event = "device"; mac = $fake; bssid = $home1; joined = $Joined; rssi = -50; ch = 6; private_mac = $true }
}

# Rule "" means: no alert at all.
$cases = @(
    @{ Name = "single deauth";                    Rule = "100520"; Event = New-Deauth "deauth" 1 },
    @{ Name = "deauth burst 1";                   Rule = "100521"; Event = New-Deauth "deauth" 20 },
    @{ Name = "deauth burst 2";                   Rule = "100521"; Event = New-Deauth "deauth" 20 },
    @{ Name = "deauth burst 3 = attack";          Rule = "100522"; Event = New-Deauth "deauth" 20 },
    @{ Name = "own access point";                 Rule = "";       Event = New-Beacon $config.home_ssid $home1 $true },
    @{ Name = "neighbour network";                Rule = "";       Event = New-Beacon "rf-siem-selftest" $fake $true },
    @{ Name = "home name, unknown access point";  Rule = "100512"; Event = New-Beacon $config.home_ssid $fake $true },
    @{ Name = "home name, no encryption";         Rule = "100511"; Event = New-Beacon $config.home_ssid $fake $false },
    @{ Name = "motion, nobody home";              Rule = "100541"; Event = New-Motion "motion" "away" },
    @{ Name = "motion, someone home";             Rule = "100542"; Event = New-Motion "motion" "home" },
    @{ Name = "motion, presence unknown";         Rule = "100542"; Event = New-Motion "motion" "unknown" },
    @{ Name = "no motion";                        Rule = "";       Event = New-Motion "idle" "away" },
    @{ Name = "unknown device joined";            Rule = "100531"; Event = New-Device $true },
    @{ Name = "unknown device trying";            Rule = "100532"; Event = New-Device $false }
)

# Open the file again for every event. The bridge adds lines too, and a file kept open here
# would remember an old end position and write over them.
$utf8 = New-Object Text.UTF8Encoding($false)
for ($i = 0; $i -lt $cases.Count; $i++) {
    $line = [ordered]@{ sensor = "esp32c3-rf" }
    foreach ($key in $cases[$i].Event.Keys) { $line[$key] = $cases[$i].Event[$key] }
    $line["board"] = "selftest"
    $line["sim"] = $true
    $line["sim_id"] = "$run-$i"
    $bytes = $utf8.GetBytes(($line | ConvertTo-Json -Compress) + "`n")
    $stream = New-Object IO.FileStream($eventFile, "Append", "Write", "ReadWrite")
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Close()
    # Wazuh handles simultaneous events in parallel, so space the bursts like the board does.
    if ($cases[$i].Name -like "deauth burst*") { Start-Sleep -Milliseconds 2700 }
}
Write-Host "Sent $($cases.Count) made-up events. Waiting for alerts, up to $waitS s..."

$expected = @($cases | Where-Object { $_.Rule }).Count
$alerts = @()
for ($t = 0; $t -lt $waitS; $t += 3) {
    Start-Sleep 3
    $complete = $alerts.Count -ge $expected    # one more look after the last expected alert, to catch extras
    $alerts = @(docker exec $manager grep "$run-" /var/ossec/logs/alerts/alerts.json | ForEach-Object { $_ | ConvertFrom-Json })
    if ($complete) { break }
}

$failed = 0
for ($i = 0; $i -lt $cases.Count; $i++) {
    $got = @($alerts | Where-Object { $_.data.sim_id -eq "$run-$i" } | ForEach-Object { $_.rule.id }) -join ","
    $ok = $got -eq $cases[$i].Rule
    if (-not $ok) { $failed++ }
    $want = if ($cases[$i].Rule) { $cases[$i].Rule } else { "none" }
    $seen = if ($got) { $got } else { "none" }
    $label = if ($ok) { "PASS" } else { "FAIL" }
    $color = if ($ok) { "Green" } else { "Red" }
    Write-Host ("{0}  {1,-34} expected {2,-7} got {3}" -f $label, $cases[$i].Name, $want, $seen) -ForegroundColor $color
}
if ($failed -gt 0) {
    Write-Host "$failed of $($cases.Count) checks failed." -ForegroundColor Red
    exit 1
}
Write-Host "All $($cases.Count) checks passed." -ForegroundColor Green
