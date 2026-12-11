@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0同步快冲云链式配置.ps1"
echo.
pause
