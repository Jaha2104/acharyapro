@echo off
title AcharyaPro - Institutional Faculty ^& Campus Suite
color 0A
cd /d "%~dp0"

echo ========================================================
echo    AcharyaPro - Institutional Faculty ^& Campus Suite
echo ========================================================
echo.

echo [1/3] Checking Python...
python --version
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH!
    pause
    exit /b
)

echo [2/3] Installing Python dependencies...
pip install -r requirements.txt --quiet

echo [3/3] Starting AcharyaPro Server on http://localhost:5000 ...
echo Open Google Chrome and go to: http://localhost:5000
echo.
python run.py
pause
