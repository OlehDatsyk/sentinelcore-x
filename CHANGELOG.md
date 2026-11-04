# Changelog

All notable changes to this project are documented here. Versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

Nothing yet.

## 0.9.0 (2026-11-04)

First public pre-release. It is versioned below 1.0.0 because live AI and threat intelligence calls, SMTP, Docker, the macOS and Linux scripts and the CI workflow have not been verified, and no independent security review has been done. See the [release notes](docs/releases/v0.9.0.md).

### Added

- **Authentication:** registration, login, logout, password reset, server-side sessions, account lockout and session management.
- **Workspaces:** tenant isolation, team roles, asset inventory, audit log and retention.
- **Overview dashboard:** KPIs with period comparison, activity and severity charts, country map, recent events and live health checks.
- **Security Monitoring:** live feed of stored events, search, filters, sorting, pagination, CSV export and an inspection panel.
- **Log Analysis:** safe uploads, parsers for common log formats, threshold-based detections and exports.
- **Threat Intelligence:** VirusTotal and AbuseIPDB clients, local checks, an indicator database and lookup history.
- **AI Security Analyst:** provider layer for Anthropic, OpenAI and Gemini, structured answers, workspace context, token tracking and a labelled demonstration mode.
- **Incident Management:** full lifecycle, notes, linked events and activity timeline.
- **Reports:** five report types with PDF and CSV export.
- **Integrations:** encrypted workspace keys, connection tests and an event ingestion API.
- **Demonstration data:** synthetic records on reserved IP ranges, labelled throughout and removable.
- **Tooling:** Windows and macOS/Linux scripts, Docker files, a CI workflow, and sample logs.
- **Documentation:** README, installation guide, contributing guide, architecture, security, API and development instructions.

### Security

Changes from the publication review:

- Password reset email now verifies the mail server's TLS certificate and host name.
- With `TRUST_PROXY_HEADERS` on, the client IP now comes from the last `X-Forwarded-For` entry. Previously a client-supplied first entry could be used to avoid per-IP rate limits or forge audit log addresses.
- `docker-compose.yml` now publishes the application on the loopback interface only, so that proxy header trust can't be abused directly.
- `.gitignore` now also covers certificates, private key stores and more local data files.

### Changed

- Python 3.12 and Node.js 22.12 are now the stated minimum versions, matching what was tested and what the frontend test tools require. The setup scripts check both.
- The setup scripts use `npm ci`, so installs follow the lockfile.
- `start.bat` and `start.command` now report a port that is already in use, and warn about a missing `.env`. `start.command` gained a `dev` mode.
- `.command` scripts are now committed as executable.

### Verified at release

| Check | Result |
|---|---|
| Backend tests, SQLite | 176 passed |
| Backend tests, PostgreSQL 16 | 176 passed |
| Alembic upgrade, drift check, downgrade and re-upgrade on PostgreSQL 16 | Passed |
| Frontend unit tests | 17 passed |
| TypeScript check and production build | Passed |
| Playwright in Microsoft Edge, including responsive checks and screenshot capture | 22 passed |
| `setup.bat` and `start.bat` from a clean copy on Windows 11 | Passed |
| Production mode start and its guards | Passed |
| `pip-audit`, `npm audit`, `bandit -ll`, `ruff` | No findings |

### Not yet verified

- Live calls to Anthropic, OpenAI, Gemini, VirusTotal and AbuseIPDB. No keys were available, so these were tested against simulated responses.
- SMTP email delivery with a real mail server.
- `docker compose`, `setup.command`, `start.command` and the GitHub Actions workflow, which have not been run.
