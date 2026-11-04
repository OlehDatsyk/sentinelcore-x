#!/usr/bin/env bash
# macOS and Linux start. Double-click on macOS, or run ./start.command
# Use ./start.command dev for hot reload. Not yet run on macOS or Linux: please report any problems.
set -euo pipefail
cd "$(dirname "$0")"

fail() { echo "[ERROR] $1" >&2; exit 1; }

open_later() {
  [ -z "${SC_NO_BROWSER:-}" ] || return 0
  (
    sleep "$2"
    if command -v open >/dev/null; then open "$1"
    elif command -v xdg-open >/dev/null; then xdg-open "$1"
    fi
  ) >/dev/null 2>&1 &
}

MODE="${1:-app}"
PORT="${PORT:-8000}"
# The Vite development proxy always forwards to port 8000.
[ "$MODE" != "dev" ] || PORT=8000
PYTHON="$PWD/backend/.venv/bin/python"

[ -x "$PYTHON" ] || fail "SentinelCore AI is not set up yet. Run ./setup.command first."
if [ ! -f .env ]; then
  echo "[WARNING] No .env file was found, so built-in development defaults will be used."
  echo "          Run ./setup.command to create one with a random SECRET_KEY."
fi
if [ "$MODE" = "dev" ]; then
  command -v npm >/dev/null || fail "npm was not found. Install Node.js 22.12 or newer from https://nodejs.org/"
  [ -d frontend/node_modules ] || fail "Frontend dependencies are not installed. Run ./setup.command first."
else
  [ -f frontend/dist/index.html ] || fail "The frontend has not been built. Run ./setup.command first."
fi

"$PYTHON" -c 'import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1",int(sys.argv[1]))) else 1)' "$PORT" \
  || fail "Port $PORT is already in use. SentinelCore AI may already be running at http://127.0.0.1:$PORT"

(cd backend && "$PYTHON" -m alembic upgrade head) || fail "Database migration failed. Check DATABASE_URL in .env."

if [ "$MODE" = "dev" ]; then
  echo "Starting the Vite dev server: http://localhost:5173 (Ctrl+C stops both servers)"
  (cd frontend && npm run dev) &
  FRONTEND_PID=$!
  trap 'pkill -P "$FRONTEND_PID" 2>/dev/null || true; kill "$FRONTEND_PID" 2>/dev/null || true' EXIT
  open_later "http://localhost:5173" 5
  cd backend
  "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" --reload --reload-dir app
else
  echo "SentinelCore AI is starting at http://127.0.0.1:${PORT} (Ctrl+C to stop)"
  open_later "http://127.0.0.1:${PORT}" 3
  cd backend
  exec "$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT"
fi
