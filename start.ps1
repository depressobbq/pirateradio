# Pirate Radio — Windows PowerShell One-Command Launcher
#
# Examples:
#   .\start.ps1                                       # Local sovereign node
#   .\start.ps1 --join seed.example.org:9001          # Join a friend's network
#   .\start.ps1 --public --anonymous                  # Anonymous public transport relay
#   .\start.ps1 --public --anonymous --public-gateway # Public read-only web portal + relay

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$Bin = Join-Path $PSScriptRoot "target\release\pirate-radio.exe"

if (-not (Test-Path $Bin)) {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Error "Rust/Cargo is not installed. Install it from https://rustup.rs and re-run .\start.ps1"
        exit 1
    }
    Write-Host "[Pirate Radio] Building optimized release binary (first run only)..."
    cargo build --release
}

& $Bin @args
