@echo off
cd /d "%~dp0"
set "PYEXE=pythonw"
where pythonw >nul 2>nul || set "PYEXE=python"

powershell -NoProfile -ExecutionPolicy Bypass -Command "$p = Start-Process -FilePath '%PYEXE%' -ArgumentList 'run.py' -WorkingDirectory '%~dp0' -WindowStyle Hidden -PassThru; Set-Content -Path '.acharyapro.pid' -Value $p.Id"
echo AcharyaPro started silently in the background (terminal hidden).
echo Open http://localhost:5000 in your browser.
timeout /t 3 >nul
