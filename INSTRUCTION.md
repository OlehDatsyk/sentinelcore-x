# Development instructions

For a developer or AI coding agent continuing work on SentinelCore AI.

## Get running

Requires Python 3.12+ and Node.js 22.12+. On Windows run `.\setup.bat`, then `.\start.bat dev` for hot reload. The app is at <http://localhost:5173>, and API docs are at <http://127.0.0.1:8000/api/docs> in non-production modes. On macOS or Linux use `./setup.command` and `./start.command dev`, which have not been run on those systems yet.

Choose **Explore the demo workspace** to get a populated account. See [docs/INSTALLATION.md](docs/INSTALLATION.md) for manual steps.

## Understand the project

Start with [ARCHITECTURE.md](ARCHITECTURE.md) for how the parts fit together, then [SECURITY.md](SECURITY.md) and this file's rules below. A request flows from a router in `backend/app/routers`, through a dependency that checks the session and role, to services in `backend/app/services`. The React pages in `frontend/src/pages` call the API through `frontend/src/lib/api.ts`.

**Current status.** Version 0.9.0. Live AI and threat intelligence calls, SMTP, Docker, the `.command` scripts and the CI workflow have not been run. Never describe these as verified until they have been, and update the README and CHANGELOG when they are.

## Rules this product depends on

These are product requirements, and most have tests. Keep them true when changing anything.

1. **Scope every query to the workspace.** Use `owned_or_404` from `app/utils.py`, or filter on `workspace_id` directly. Another tenant's row must return 404. When you add a route, add it to `tests/test_isolation.py`.
2. **Never fabricate.** No hardcoded statistics, invented evidence or inferred reputation verdicts. If there is no data, say so.
3. **Label the source.** Synthetic rows have `is_demo=True`. The rule-based assistant reports `mode="demo"`. Intel results carry `provider`, `verified` and `sample`. Show these labels in the UI, and use the `DemoTag` and `ModeLabel` components.
4. **Keep observation and interpretation apart.** Findings use `confirmed_observation` or `suspicious_indicator`. Say "consistent with" and give a benign alternative. Never state that an attack occurred unless the evidence shows it directly.
5. **Treat log content as hostile.** It can contain markup, formula payloads and prompt injection. Render it as text, write CSV through `to_csv`, and keep it inside the AI data block.
6. **Secrets stay on the backend.** They must never reach responses, logs, audit details or error messages.
7. **No dead controls.** If a feature cannot work, label it unavailable.

## Repository map

```
backend/
  app/
    main.py            App, middleware, error handling, static serving
    config.py          Settings and production guards
    database.py        Engine, sessions, UTCDateTime type
    models.py          All tables
    schemas.py         Request and response models
    security.py        Hashing, tokens, encryption, rate limiter
    deps.py            Auth and role dependencies, audit()
    routers/           HTTP layer, one file per area
    services/
      logparser.py     Validate, decode, parse and normalise logs
      detections.py    Findings from parsed records
      log_pipeline.py  Upload job: parse, detect, store, delete raw file
      worker.py        Thread pool, health, retention
      intel.py         Local checks, VirusTotal, AbuseIPDB, samples
      metrics.py       Dashboard figures, risk score, playbooks
      reports.py       Report content and PDF/CSV rendering
      seed.py          Synthetic demo data
      sample_logs.py   Synthetic log generators
      ai/              base (interface, schemas, prompts), providers,
                       context (data retrieval), demo (rule template), service
  migrations/          Alembic
  tests/
frontend/
  src/
    App.tsx            Routes
    lib/               api, auth, format, geo, types
    components/        ui (design system), Layout, charts, ThreatMap, shared panels
    pages/             One file per page
    test/              Vitest
  e2e/                 Playwright flows and screenshot capture
docs/                  Installation guide, release notes, screenshots
sample_data/           Synthetic logs from scripts/generate_sample_logs.py
scripts/               Sample log generator, .env initialiser
setup.*, start.*       Setup and start scripts for Windows (.bat) and macOS/Linux (.command)
```

## Common tasks

**Change the schema.** Edit `models.py`, then from `backend` run `.venv\Scripts\python -m alembic revision --autogenerate -m "describe change"`. Review the file. Datetime columns must use `UTCDateTime`. Avoid SQL datetime arithmetic, which is not portable between SQLite and PostgreSQL. `test_migrations_match_models_and_can_be_reversed` fails if a migration is missing.

**Add an API route.** Put it in a router, use a dependency for access (`CurrentUser`, `Writer` or `Admin`), give it a Pydantic response model, and call `audit()` for changes. Add tests, update `API_DOCUMENTATION.md`, and add types to `frontend/src/lib/types.ts`.

**Add a log format.** Add a regex branch in `_parse_line`, or field names to `_ALIASES` for structured data, then a generator in `sample_logs.py` and tests. Attack signatures only run on records with web context.

**Add a detection.** Add a function in `detections.py`, call it from `analyse()`, and state its threshold in the finding text. Test both firing and not firing.

**Add an AI provider.** Subclass `AIProvider` in `services/ai/providers.py`, register it in `PROVIDERS`, and map its failures to `AIError`. Add it to `_env_key` and `_env_model` in `service.py`, to `CATALOG` in `routers/integrations.py`, and to the settings. Test its error mapping as `test_http_provider_errors` does.

**Build UI.** Use the components in `components/ui.tsx` and the theme tokens in `index.css`. Every data view needs loading, error and empty states. Severity is always shown with text, not colour alone. Check the result in a browser at desktop and mobile widths.

## Testing

Before finishing a change, run:

- `pytest` in `backend`
- `npm run build`, `npm test` and `npm run test:e2e` in `frontend`

Backend tests set their own environment, so your `.env` and API keys are never used. Playwright starts its own server on a temporary database and overwrites `docs/screenshots`, so restore those files with `git checkout -- docs/screenshots` unless your change affects them.

To run one backend test, use `.venv\Scripts\python -m pytest tests/test_auth.py -k lockout`. To run one browser test, use `npx playwright test -g "password reset"`.

## Debugging

- **API errors.** Responses show only a generic message and a `request_id`. Find that ID in the server's console output for the traceback.
- **Failed uploads.** The upload stores a safe message, and the details are in the server log. Uploads in progress when the server restarts are marked failed.
- **AI failures.** Provider errors map to `AIError` in `services/ai`. Check **Integrations** for the key source and last test result, and `/api/v1/ai/status` for mode and health.
- **"Missing required client header" (403).** The request didn't send `X-SentinelCore-Client: web`. Send requests through `lib/api.ts`.
- **Blank data after sign-in.** Check the browser's Network panel for 401 responses. In development, use the Vite address on port 5173 or the app on port 8000, not a mix.
- **Database state.** The SQLite file is `backend/data/sentinelcore.db`. Stop the server and delete `backend/data` to start again. This permanently deletes local data.
- **Browser test failures.** Traces are kept in `frontend/test-results`. Open one with `npx playwright show-trace`.

## Decisions to know about

- Sessions are opaque server-side tokens rather than JWTs, so they can be revoked immediately.
- Mutating requests must send `X-SentinelCore-Client: web`. `lib/api.ts` does this. Ingestion is exempt, as it uses a token and no cookie.
- Raw uploaded files are deleted after processing. Aggregates and flagged lines are kept.
- AI history stores questions and summaries, not the data blocks, so old context does not pile up. Fresh workspace data is retrieved for each question.
- Demo timestamps are shifted forward on startup and every six hours, so a demo opened later still shows recent activity.
- The Anthropic provider uses structured outputs, `effort: high`, a cached system prompt and server-side refusal fallbacks. Security topics can trigger the cyber safety classifier, so refusals are handled explicitly.
- Severity colours were checked for colour-blind separation on the card background. Re-check if you change them.
- The frontend has no environment variables on purpose, so no secret can be compiled into it. Vite's dev proxy is fixed to port 8000.
- `.bat` files must keep CRLF line endings and `.command` files LF, as set in `.gitattributes`. On Windows, Git doesn't record the executable bit by itself, so use `git update-index --chmod=+x` for any new `.command` file.

## Good next steps

- Run live checks with real provider keys.
- Move the rate limiter and job queue to Redis to allow several workers.
- Add email invitations, SSO and MFA.
- Add a GeoIP lookup for uploaded logs, labelled as approximate.
- Add detection rule management per workspace.
