# Builds one of the two firmwares and loads it onto the board.
# Run: powershell -ExecutionPolicy Bypass -File scripts\flash.ps1 sniffer
#
# -CompileOnly   build it, but leave the board alone
# -Port COM5     which board, if several are plugged in
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("sniffer", "motion")]
    [string]$Mode,
    [switch]$CompileOnly,
    [string]$Port = ""
)

$fqbn   = "esp32:esp32:esp32c3:CDCOnBoot=cdc"
$repo   = Split-Path $PSScriptRoot -Parent
$sketch = Join-Path $repo "firmware\$Mode"
$build  = Join-Path $repo "build\$Mode"

# An open shell does not see programs installed after it started.
$env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
            [Environment]::GetEnvironmentVariable("Path", "User")

if (-not (Test-Path (Join-Path $sketch "$Mode.ino"))) {
    Write-Host "FAILED: there is no firmware in $sketch" -ForegroundColor Red
    exit 1
}

arduino-cli compile --warnings all -b $fqbn --build-path $build $sketch
if ($LASTEXITCODE -ne 0) {
    Write-Host "FAILED: the firmware did not compile. The board was not touched." -ForegroundColor Red
    exit 1
}
if ($CompileOnly) {
    Write-Host "COMPILED $Mode. The board was not touched." -ForegroundColor Green
    exit 0
}

# 303A is the USB ID of the ESP32-C3 itself.
$ports = @(Get-PnpDevice -Class Ports -PresentOnly -ErrorAction SilentlyContinue |
    Where-Object { $_.InstanceId -like "USB\VID_303A*" } |
    ForEach-Object { [regex]::Match($_.FriendlyName, "COM\d+").Value })
if ($Port) { $ports = @($ports | Where-Object { $_ -eq $Port }) }
if ($ports.Count -ne 1) {
    Write-Host "FAILED: expected 1 board, found $($ports.Count) $($ports -join ', '). Plug in one board, or add -Port and its name, like -Port COM5." -ForegroundColor Red
    exit 1
}

arduino-cli upload -p $ports[0] -b $fqbn --input-dir $build $sketch
if ($LASTEXITCODE -ne 0) {
    Write-Host "FAILED: upload to $($ports[0]). Close any program that is reading the board, then try again." -ForegroundColor Red
    exit 1
}
Write-Host "LOADED $Mode on $($ports[0])" -ForegroundColor Green
