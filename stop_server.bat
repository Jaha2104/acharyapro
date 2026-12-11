@echo off
cd /d "%~dp0"
if exist ".acharyapro.pid" (
    set /p PID=<".acharyapro.pid"
    taskkill /PID %PID% /F >nul 2>nul
    del /f /q ".acharyapro.pid" >nul 2>nul
    echo AcharyaPro background server stopped.
) else (
    taskkill /IM pythonw.exe /F >nul 2>nul
    echo Stopped running background Python server (if any).
)
timeout /t 2 >nul
