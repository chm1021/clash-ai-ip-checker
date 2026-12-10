@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动 Clash Verge AI 节点 IP 纯净度检测看板...
node server.mjs --open
pause
