@echo off
setlocal EnableExtensions
title SentinelCore AI setup
cd /d "%~dp0"

echo.
echo  SentinelCore AI setup
echo  =====================
echo.
echo Checking requirements

set "PY="
where py >nul 2>nul && py -3.12 --version >nul 2>nul && set "PY=py -3.12"
if not defined PY (
    where py >nul 2>nul && py -3 --version >nul 2>nul && set "PY=py -3"
)
if not defined PY (
    where python >nul 2>nul && python --version >nul 2>nul && set "PY=python"
)
if not defined PY (
    echo [ERROR] Python was not found. Install Python 3.12 from https://www.python.org/downloads/
    echo         During installation, tick "Add python.exe to PATH".
    goto :fail
)
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)"
if errorlevel 1 (
    echo [ERROR] Python 3.12 or newer is required. This version was found:
    %PY% --version
    goto :fail
)

where node >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Node.js was not found. Install Node.js 22.12 or newer from https://nodejs.org/
    goto :fail
)
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=12)?0:1)"
if errorlevel 1 (
    echo [ERROR] Node.js 22.12 or newer is required. This version was found:
    node --version
    goto :fail
)
where npm >nul 2>nul
if errorlevel 1 (
    echo [ERROR] npm was not found. It is included with Node.js, so reinstall from https://nodejs.org/
    goto :fail
)
if not exist ".env.example" (
    echo [ERROR] .env.example is missing. Restore it with: git checkout -- .env.example
    goto :fail
)

echo [1/5] Creating the Python environment
rem A working environment must be able to run pip. A partial one is rebuilt, up to twice.
set "VENV_TRIES=0"
:venv_check
if exist "backend\.venv\Scripts\python.exe" (
    "backend\.venv\Scripts\python.exe" -m pip --version >nul 2>nul
    if not errorlevel 1 goto :venv_ready
)
if "%VENV_TRIES%"=="2" (
    echo [ERROR] The Python environment could not be created. For details, run:
    echo         %PY% -m venv backend\.venv
    goto :fail
)
set /a VENV_TRIES+=1
if exist "backend\.venv" rmdir /s /q "backend\.venv"
%PY% -m venv "backend\.venv" >nul 2>nul
goto :venv_check
:venv_ready

echo [2/5] Installing backend dependencies
"backend\.venv\Scripts\python.exe" -m pip install --quiet --disable-pip-version-check -r "backend\requirements-dev.txt"
if errorlevel 1 (
    echo [ERROR] Backend dependencies could not be installed. Check your internet connection.
    goto :fail
)

echo [3/5] Preparing configuration
if exist ".env" (
    echo       Keeping your existing .env.
    goto :frontend
)
copy /y ".env.example" ".env" >nul
if errorlevel 1 (
    echo [ERROR] .env could not be created.
    goto :fail
)
"backend\.venv\Scripts\python.exe" "scripts\init_env.py"
if errorlevel 1 (
    del ".env"
    echo [ERROR] A SECRET_KEY could not be generated.
    goto :fail
)
echo       Created .env with a new random SECRET_KEY.

:frontend
echo [4/5] Installing frontend dependencies and building
pushd frontend
call npm ci --no-fund --no-audit --loglevel=error
if errorlevel 1 (
    popd
    echo [ERROR] Frontend dependencies could not be installed. If this folder is synced by OneDrive,
    echo         pause syncing and run setup.bat again.
    goto :fail
)
call npm run build --silent
if errorlevel 1 (
    popd
    echo [ERROR] The frontend build failed.
    goto :fail
)
popd

echo [5/5] Applying database migrations
pushd backend
".venv\Scripts\python.exe" -m alembic upgrade head
if errorlevel 1 (
    popd
    echo [ERROR] Database migrations failed. If you set DATABASE_URL in .env, check that value and
    echo         that the database server is running.
    goto :fail
)
popd

echo.
echo  Setup complete. Run start.bat to launch SentinelCore AI.
echo.
if not defined SC_NO_PAUSE pause
exit /b 0

:fail
echo.
echo  Setup did not finish. Read the message above, fix the problem and run setup.bat again.
echo.
if not defined SC_NO_PAUSE pause
exit /b 1
