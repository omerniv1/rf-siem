# Installs everything needed to build for and talk to the ESP32-C3. Safe to run twice.
# Downloads about 1.3 GB the first time.
# Run: powershell -ExecutionPolicy Bypass -File scripts\setup-board-tools.ps1
#
# -Part python   only the Python environment
# -Part arduino  only the Arduino tools
# -Part all      both (default)
param(
    [ValidateSet("all", "arduino", "python")]
    [string]$Part = "all"
)

$espIndexUrl     = "https://espressif.github.io/arduino-esp32/package_esp32_index.json"
$coreVersion     = "3.3.13"
$espectreVersion = "3.2.3"
$repo            = Split-Path $PSScriptRoot -Parent

function Assert-LastCommand([string]$What) {
    if ($LASTEXITCODE -ne 0) {
        Write-Host "SETUP FAILED: $What (exit code $LASTEXITCODE)" -ForegroundColor Red
        exit 1
    }
}

function Update-SessionPath {
    # An open shell does not see programs installed after it started.
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
}

if ($Part -ne "arduino") {
    Write-Host "== Python environment (.venv) with pyserial"
    $venvPython = Join-Path $repo ".venv\Scripts\python.exe"
    if (-not (Test-Path $venvPython)) {
        py -m venv (Join-Path $repo ".venv")
        Assert-LastCommand "create .venv"
    }
    & $venvPython -m pip install --disable-pip-version-check pyserial
    Assert-LastCommand "install pyserial"
}

if ($Part -ne "python") {
    Write-Host "== Arduino CLI"
    Update-SessionPath
    if (-not (Get-Command arduino-cli -ErrorAction SilentlyContinue)) {
        winget install --id ArduinoSA.CLI -e
        Assert-LastCommand "install Arduino CLI"
        Update-SessionPath
    }
    arduino-cli version
    Assert-LastCommand "run arduino-cli"

    Write-Host "== Arduino CLI settings"
    $configFile = Join-Path $env:LOCALAPPDATA "Arduino15\arduino-cli.yaml"
    if (-not (Test-Path $configFile)) {
        arduino-cli config init
        Assert-LastCommand "create the Arduino CLI config"
    }
    $urls = "$(arduino-cli config get board_manager.additional_urls)"
    if (-not $urls.Contains($espIndexUrl)) {
        arduino-cli config add board_manager.additional_urls $espIndexUrl
        Assert-LastCommand "add the ESP32 package address"
    }
    # The default of 60 s can stop the big downloads.
    arduino-cli config set network.connection_timeout 600s
    Assert-LastCommand "set the download timeout"

    Write-Host "== ESP32 core $coreVersion (the big download)"
    arduino-cli core update-index
    Assert-LastCommand "update the package index"
    arduino-cli core install "esp32:esp32@$coreVersion"
    Assert-LastCommand "install the ESP32 core"

    Write-Host "== ESPectre library $espectreVersion"
    arduino-cli lib install "ESPectre@$espectreVersion"
    Assert-LastCommand "install ESPectre"

    arduino-cli core list
    arduino-cli lib list
}

Write-Host "SETUP OK ($Part)" -ForegroundColor Green
