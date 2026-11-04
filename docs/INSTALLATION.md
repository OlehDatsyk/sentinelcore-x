# Installation guide

Most people only need the [quick start](../README.md#quick-start). This guide covers each step by hand, PostgreSQL, and troubleshooting.

Replace `YOUR-USERNAME` in the clone commands with the GitHub account hosting the repository.

## Requirements

| Software | Version | Check with |
|---|---|---|
| Python | 3.12 or newer. Tested on 3.12.10 | `python --version` |
| Node.js, with npm | 22.12 or newer. Tested on 24.20.0 | `node --version` |
| Git | Any recent version | `git --version` |

On Windows, tick **Add python.exe to PATH** when installing Python.

## Windows, using the scripts

Tested on Windows 11. These commands work in PowerShell and Command Prompt.

```powershell
git clone https://github.com/YOUR-USERNAME/sentinelcore-ai.git
cd sentinelcore-ai
.\setup.bat
.\start.bat
```

You can also double-click `setup.bat` and then `start.bat` in File Explorer.

| Script | What it does |
|---|---|
| `setup.bat` | Checks Python and Node.js, creates `backend\.venv`, installs dependencies, creates `.env` if there isn't one, builds the frontend and applies migrations. It is safe to run again |
| `start.bat` | Checks setup was done and the port is free, applies migrations, starts the application and opens your browser |
| `start.bat dev` | The same, with hot reload on port 5173 and the API on port 8000 |

## Windows, step by step

Run these in PowerShell from the folder where you want the project.

**1. Clone the repository.**

```powershell
git clone https://github.com/YOUR-USERNAME/sentinelcore-ai.git
cd sentinelcore-ai
```

**2. Create the Python environment and install backend dependencies.** Use `python` in place of `py -3.12` if you don't have the Python launcher.

```powershell
py -3.12 -m venv backend\.venv
backend\.venv\Scripts\python -m pip install -r backend\requirements-dev.txt
```

**3. Create the environment file.** The second command generates a random `SECRET_KEY`. It also sets `EXPOSE_RESET_TOKEN=true`, which shows password reset codes on screen for local use.

```powershell
copy .env.example .env
backend\.venv\Scripts\python scripts\init_env.py
```

**4. Install frontend dependencies and build.**

```powershell
cd frontend
npm ci
npm run build
cd ..
```

**5. Configure the database and run migrations.** SQLite needs no configuration, and its file is created at `backend\data\sentinelcore.db`. To use PostgreSQL, see [below](#using-postgresql) first.

```powershell
cd backend
.venv\Scripts\python -m alembic upgrade head
```

**6. Start the application.** From `backend`:

```powershell
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**7. Open the application** at <http://127.0.0.1:8000>. FastAPI serves the built frontend, so no separate frontend server is needed.

### Running backend and frontend separately

For development with hot reload, use two terminals.

Terminal 1, from `backend`:

```powershell
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app
```

Terminal 2, from `frontend`:

```powershell
npm run dev
```

Then open <http://localhost:5173>. Vite forwards `/api` requests to port 8000, so the API must use that port.

## macOS and Linux

These commands have not been run yet, because development was on Windows. Please report any problems.

**Using the scripts:**

```bash
git clone https://github.com/YOUR-USERNAME/sentinelcore-ai.git
cd sentinelcore-ai
./setup.command
./start.command
```

Use `./start.command dev` for hot reload.

**Step by step:**

```bash
git clone https://github.com/YOUR-USERNAME/sentinelcore-ai.git
cd sentinelcore-ai
python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -r backend/requirements-dev.txt
cp .env.example .env
backend/.venv/bin/python scripts/init_env.py
(cd frontend && npm ci && npm run build)
cd backend
.venv/bin/python -m alembic upgrade head
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## Using PostgreSQL

Tested on PostgreSQL 16.

1. Create a database and user. Choose your own password.

   ```sql
   CREATE USER sentinelcore WITH PASSWORD 'choose-a-password';
   CREATE DATABASE sentinelcore OWNER sentinelcore;
   ```

2. Set the connection in `.env`:

   ```ini
   DATABASE_URL=postgresql://sentinelcore:choose-a-password@localhost:5432/sentinelcore
   ```

3. Apply migrations from `backend`. `start.bat` and `start.command` also do this each time.

   ```powershell
   .venv\Scripts\python -m alembic upgrade head
   ```

## Adding API keys

The application works without keys in demonstration mode. To enable real services, either:

- add keys to `.env` and restart, which applies to all workspaces, or
- open **Integrations** in the application and add a key, which is stored encrypted for that workspace.

Use **Test connection** on the Integrations page to confirm each key. These connections have not yet been tested with real accounts, so the first live check is worthwhile.

## Troubleshooting

| Problem | Solution |
|---|---|
| `setup.bat` is not recognised | In PowerShell, run `.\setup.bat` from the project folder |
| Python or Node.js not found, or the wrong version | Install the required version, open a new terminal and run setup again |
| `Port 8000 is already in use` | The application may already be running, so try <http://127.0.0.1:8000>. Otherwise stop the other program, or run `$env:PORT="8001"; .\start.bat` in PowerShell |
| `npm ci` fails with `EPERM` or the database is locked | The folder may be synced by OneDrive. Pause syncing or move the project to an unsynced folder |
| Sign-in does not persist on a deployed server | Production uses Secure cookies, so it must be served over HTTPS |
| The application refuses to start in production | `SECRET_KEY` must be at least 32 random characters, and `EXPOSE_RESET_TOKEN` must be `false` |
| A key on the Integrations page stopped working | Stored keys become unreadable if `SECRET_KEY` or `ENCRYPTION_KEY` changes. Enter them again |
| Start over with a fresh local database | Stop the application and delete `backend\data`. **This permanently deletes your local data.** It is recreated on the next start |
