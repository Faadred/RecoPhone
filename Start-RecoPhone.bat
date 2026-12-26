@echo off
title RecoPhone
cd /d "%~dp0"
if exist "%~dp0target\release\recophone-desktop.exe" (
    start "" "%~dp0target\release\recophone-desktop.exe"
    exit /b 0
)
if exist "%~dp0target\debug\recophone-desktop.exe" (
    start "" "%~dp0target\debug\recophone-desktop.exe"
    exit /b 0
)
echo Building and launching RecoPhone Desktop...
cd /d "%~dp0apps\desktop"
bun run tauri dev
