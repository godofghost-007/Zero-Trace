@echo off
title ZeroTrace Launcher
cd /d "%~dp0"

echo Starting ZeroTrace engine...
start "ZeroTrace Engine" cmd /k ".venv\Scripts\python.exe -m scripts.live_engine"

echo Starting ZeroTrace web UI...
start "ZeroTrace BFF" cmd /k "cd /d %~dp0frontend && ..\.venv\Scripts\python.exe -m flask --app backend:create_app run --host=127.0.0.1 --port=3000 --no-reload"

echo.
echo ZeroTrace is starting. Open http://127.0.0.1:3000 once the engine finishes loading.
echo Local sign-in credentials are in frontend\instance\local-credentials.txt on first run.
pause