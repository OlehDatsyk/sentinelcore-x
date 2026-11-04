@echo off
setlocal EnableExtensions
title SentinelCore AI
cd /d "%~dp0"

set "PYTHON=%~dp0backend\.venv\Scripts\python.exe"
set "MODE=app"
if /i "%~1"=="dev" set "MODE=dev"
if not defined PORT set "PORT=8000"
rem The Vite development proxy always forwards to port 8000.
if "%MODE%"=="dev" set "PORT=8000"

if not exist "%PYTHON%" (
    echo [ERROR] SentinelCore AI is not set up yet. Run setup.bat first.
    goto :fail
)
if not exist ".env" (
    echo [WARNING] No .env file was found, so built-in development defaults will be used.
    echo           Run setup.bat to create one with a random SECRET_KEY.
)
if "%MODE%"=="dev" goto :check_dev
if not exist "frontend\dist\index.html" (
    echo [ERROR] The frontend has not been built. Run setup.bat first.
    goto :fail
)
goto :check_port

:check_dev
where npm >nul 2>nul
if errorlevel 1 (
    echo [ERROR] npm was not found. Install Node.js 22.12 or newer from https://nodejs.org/
    goto :fail
)
if not exist "frontend\node_modules" (
    echo [ERROR] Frontend dependencies are not installed. Run setup.bat first.
    goto :fail
)

:check_port
"%PYTHON%" -c "import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(('127.0.0.1',int(sys.argv[1]))) else 1)" %PORT%
if errorlevel 1 (
    echo [ERROR] Port %PORT% is already in use. SentinelCore AI may already be running at
    echo         http://127.0.0.1:%PORT%
    echo         Stop that program first. To use another port in app mode: set PORT=8001
    goto :fail
)

pushd backend
"%PYTHON%" -m alembic upgrade head
if errorlevel 1 (
    popd
    echo [ERROR] Database migration failed. Check DATABASE_URL in .env.
    goto :fail
)

if "%MODE%"=="dev" goto :run_dev

echo.
echo  SentinelCore AI is starting at http://127.0.0.1:%PORT%
echo  Press Ctrl+C to stop it.
echo.
if not defined SC_NO_BROWSER start "" /b cmd /c "timeout /t 4 >nul & start http://127.0.0.1:%PORT%"
"%PYTHON%" -m uvicorn app.main:app --host 127.0.0.1 --port %PORT%
goto :stopped

:run_dev
echo Starting the Vite dev server in a second window: http://localhost:5173
start "SentinelCore AI frontend" /d "%~dp0frontend" cmd /k npm run dev
if not defined SC_NO_BROWSER start "" /b cmd /c "timeout /t 5 >nul & start http://localhost:5173"
"%PYTHON%" -m uvicorn app.main:app --host 127.0.0.1 --port %PORT% --reload --reload-dir app

:stopped
set "RESULT=%ERRORLEVEL%"
popd
exit /b %RESULT%

:fail
echo.
if not defined SC_NO_PAUSE pause
exit /b 1
