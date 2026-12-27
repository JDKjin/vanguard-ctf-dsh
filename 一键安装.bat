@echo off
chcp 65001 >nul
title VANGUARD CTF 全套安装器
echo 正在启动 VANGUARD CTF 全套安装器（guosai2026 Agent + @local/dsh-ctf 插件）...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
echo.
pause
