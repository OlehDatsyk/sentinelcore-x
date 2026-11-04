#!/usr/bin/env bash
# macOS and Linux setup. Double-click on macOS, or run ./setup.command
# Not yet run on macOS or Linux: please report any problems.
set -euo pipefail
cd "$(dirname "$0")"

fail() { echo "[ERROR] $1" >&2; exit 1; }
trap 'echo; echo "Setup did not finish. Read the message above, fix the problem and run ./setup.command again." >&2' ERR

echo "Checking requirements"
command -v python3 >/dev/null || fail "Python was not found. Install Python 3.12 from https://www.python.org/downloads/"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' \
  || fail "Python 3.12 or newer is required. Found: $(python3 --version)"
command -v node >/dev/null || fail "Node.js was not found. Install Node.js 22.12 or newer from https://nodejs.org/"
node -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=12)?0:1)" \
  || fail "Node.js 22.12 or newer is required. Found: $(node --version)"
command -v npm >/dev/null || fail "npm was not found. It is included with Node.js: https://nodejs.org/"
[ -f .env.example ] || fail ".env.example is missing. Restore it with: git checkout -- .env.example"

echo "[1/5] Creating the Python environment"
# A working environment must be able to run pip. A partial one is rebuilt, up to twice.
for attempt in 1 2 3; do
  if [ -x backend/.venv/bin/python ] && backend/.venv/bin/python -m pip --version >/dev/null 2>&1; then
    break
  fi
  [ "$attempt" != 3 ] || fail "The Python environment could not be created. For details, run: python3 -m venv backend/.venv"
  rm -rf backend/.venv
  python3 -m venv backend/.venv >/dev/null 2>&1 || true
done

echo "[2/5] Installing backend dependencies"
backend/.venv/bin/python -m pip install --quiet --disable-pip-version-check -r backend/requirements-dev.txt

echo "[3/5] Preparing configuration"
if [ -f .env ]; then
  echo "      Keeping your existing .env."
else
  cp .env.example .env
  backend/.venv/bin/python scripts/init_env.py || { rm -f .env; fail "A SECRET_KEY could not be generated."; }
  echo "      Created .env with a new random SECRET_KEY."
fi

echo "[4/5] Installing frontend dependencies and building"
(cd frontend && npm ci --no-fund --no-audit --loglevel=error && npm run build --silent)

echo "[5/5] Applying database migrations"
(cd backend && .venv/bin/python -m alembic upgrade head)

echo
echo "Setup complete. Run ./start.command to launch SentinelCore AI."
