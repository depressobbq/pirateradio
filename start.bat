@echo off
REM Pirate Radio — Windows Command Prompt Launcher
setlocal
cd /d "%~dp0"
set "BIN=%~dp0target\release\pirate-radio.exe"

if not exist "%BIN%" (
    where cargo >nul 2>nul
    if errorlevel 1 (
        echo Rust/Cargo is not installed. Install it from https://rustup.rs and re-run start.bat
        exit /b 1
    )
    echo [Pirate Radio] Building optimized release binary (first run only)...
    cargo build --release || exit /b 1
)

"%BIN%" %*
