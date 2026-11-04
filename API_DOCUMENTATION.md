# API documentation

Base URL: `/api/v1`. Interactive documentation is at `/api/docs` outside production, for example <http://127.0.0.1:8000/api/docs>. It is disabled in production.

## Conventions

**Authentication.** Browser clients use the HttpOnly session cookie set at sign-in. The ingestion endpoint uses an `X-API-Key` token.

**CSRF header.** Every `POST`, `PUT`, `PATCH` and `DELETE` must send `X-SentinelCore-Client: web`, except ingestion.

**Pagination.** List endpoints accept `page` and `page_size`, and return `{ "items": [], "total": 0, "page": 1, "page_size": 25 }`.

**Errors.** Errors return `{ "detail": "Message" }`. Validation errors also include `errors`, a list of `{ field, message }`.

| Status | Meaning |
|---|---|
| 401 | Not signed in, or the session expired |
| 403 | The role does not allow this, or the client header is missing |
| 404 | Not found, including records in another workspace |
| 409 | Conflict with existing data or state |
| 413, 415 | Upload too large, or an unsupported type |
| 422 | Validation failed |
| 429 | Rate limited. See `Retry-After` |
| 502, 504 | An AI provider failed or timed out |

**Roles.** `viewer` can read. `analyst` can also change data (marked W). `owner` and `admin` can also manage settings (marked A). Other routes need any signed-in user unless marked Public.

## Authentication

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/auth/config` | Public | Flags for the sign-in page |
| POST | `/auth/register` | Public | Create a user and workspace |
| POST | `/auth/login` | Public | Sign in |
| POST | `/auth/demo-login` | Public, when enabled | Enter the demo workspace |
| POST | `/auth/logout` | | End this session |
| GET, PATCH | `/auth/me` | | Read current user and workspace, or update profile |
| POST | `/auth/change-password` | | Change password, revoking other sessions |
| POST | `/auth/forgot-password` | Public | Issue a reset code. The response never reveals whether the account exists |
| POST | `/auth/reset-password` | Public | Use a reset code |
| GET | `/auth/sessions` | | List your sessions |
| DELETE | `/auth/sessions/{id}` | | Revoke a session |

```json
POST /auth/register
{ "email": "a@example.com", "full_name": "A Person", "workspace_name": "Acme",
  "password": "at-least-12-characters-1", "load_demo_data": true }
```

## Workspace

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/workspace` | | Read settings |
| PATCH | `/workspace` | A | Update `name`, `timezone`, `retention_days`, `ai_provider` |
| GET | `/workspace/members` | | List members |
| POST | `/workspace/members` | A | Add a member. Returns a temporary password once |
| PATCH | `/workspace/members/{id}` | A | Change `role` or `is_active` |
| POST, DELETE | `/workspace/demo-data` | A | Load or remove synthetic data. Real data is untouched |
| GET, POST | `/workspace/assets` | W to create | List (`q`) or add assets |
| PUT, DELETE | `/workspace/assets/{id}` | W | Update or delete an asset |
| GET | `/workspace/audit` | A | Audit log, filtered with `action` |

## Dashboard and system

| Method | Path | Purpose |
|---|---|---|
| GET | `/dashboard/summary` | KPI values with comparison to the prior 7 days |
| GET | `/dashboard/timeseries?range=24h\|7d\|30d` | Event counts by severity over time |
| GET | `/dashboard/severity?range=` | Severity totals |
| GET | `/dashboard/geo?range=` | Events per country, plus a count of events with no location |
| GET | `/system/health` | Live status of API, database, ingestion, AI and background processing |
| GET | `/search?q=` | Search events, incidents, indicators and uploads |
| GET | `/notifications` | Recent notable items, and unread count |
| POST | `/notifications/read` | Mark all as read |
| GET | `/healthz` (no `/api/v1` prefix) | Public up or down probe |

## Events

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/events` | | Search and filter |
| GET | `/events/facets` | | Categories and types in use |
| GET | `/events/export` | | CSV export using the same filters, up to 50,000 rows |
| POST | `/events/simulate` | W | Add one event marked as synthetic |
| GET | `/events/{id}` | | Details, evidence, risk factors, related events, next steps and latest analysis |
| PATCH | `/events/{id}` | W | Set `status`: `new`, `investigating`, `resolved` or `false_positive` |
| POST | `/events/{id}/analyze` | W | Generate an explanation |

`GET /events` filters: `q`, `severity`, `category`, `event_type`, `status` (repeatable), `start`, `end`, `since`, `upload_id`, `channel`. Sorting: `sort` is one of `occurred_at`, `ref`, `event_type`, `source_ip`, `destination_ip`, `severity`, `status`, `category`, and `order` is `asc` or `desc`.

### Ingestion

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/ingest/events` | `X-API-Key` token | Add up to 500 events per request |

Create a token on the Integrations page.

```bash
curl -X POST http://127.0.0.1:8000/api/v1/ingest/events -H "X-API-Key: YOUR_TOKEN" -H "Content-Type: application/json" -d "{\"events\":[{\"source\":\"my-firewall\",\"category\":\"Network\",\"event_type\":\"network.denied\",\"severity\":\"low\",\"description\":\"Denied TCP/22\",\"source_ip\":\"198.51.100.7\"}]}"
```

Required fields: `source`, `category`, `event_type`, `severity` (`critical`, `high`, `medium`, `low` or `info`) and `description`. Optional fields: `occurred_at`, `source_ip`, `destination_ip`, `username`, `country_code`, `evidence`. The response is `202` with `{ "accepted": 1, "ids": [] }`.

## Log analysis

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/logs/uploads` | W | Multipart field `file`. Returns `202`, then poll for status |
| GET | `/logs/uploads` | | List, with `q` and `status` |
| GET | `/logs/uploads/{id}` | | Status, results and latest AI analysis |
| POST | `/logs/uploads/{id}/analyze` | W | Run AI analysis |
| GET | `/logs/uploads/{id}/export?format=csv\|json` | | Export results |
| DELETE | `/logs/uploads/{id}` | W | Delete the analysis and its events |

Each finding has a `classification` of `confirmed_observation` or `suspicious_indicator`.

## Incidents

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/incidents` | | Filter with `q`, `status`, `severity`, `assignee_id` (or `unassigned`). Sort with `sort`, `order` |
| POST | `/incidents` | W | Create, optionally with `event_ids` |
| GET | `/incidents/{id}` | | Details, notes, activity and events |
| PATCH | `/incidents/{id}` | W | Update `title`, `description`, `severity`, `status`, `assignee_id` |
| DELETE | `/incidents/{id}` | W | Delete. Linked events are kept |
| POST | `/incidents/{id}/notes` | W | Add a note |
| POST | `/incidents/{id}/events` | W | Link `event_ids` |
| DELETE | `/incidents/{id}/events/{eventId}` | W | Unlink an event |

Status values: `new`, `investigating`, `contained`, `resolved`, `closed`.

## Threat intelligence

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/intel/status` | | Configured providers and sample indicators |
| POST | `/intel/lookup` | W | Analyse `{ "value": "...", "indicator_type": null }` |
| GET | `/intel/lookups` | | History, with `q` |
| GET | `/intel/lookups/{id}` | | One lookup |
| GET, POST | `/intel/indicators` | W to create | List (`q`, `indicator_type`, `risk_level`) or add |
| DELETE | `/intel/indicators/{id}` | W | Delete |

A lookup's `mode` is `live` (a provider responded), `local` (local checks only) or `demo` (sample data). `risk_level` is `unknown` unless a source supplied a rating. Each entry in `results.sources` has `provider`, `status`, `verified` and optionally `sample`, `risk`, `summary` and `data`. Live results are cached for 60 minutes to respect provider limits.

## AI Security Analyst

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/ai/status` | | `mode` (`live` or `demo`), provider, health and token use |
| GET, POST | `/ai/conversations` | W to create | Your conversations. Optional `title`, `context_type` (`event`, `incident`, `upload`), `context_id` |
| GET, PATCH, DELETE | `/ai/conversations/{id}` | W to change | Read with messages, update, or delete |
| POST | `/ai/conversations/{id}/messages` | W | Ask `{ "content": "..." }` |

The reply's `structured` field contains `summary`, `evidence`, `risk_level`, `risk_assessment`, `possible_explanation`, `recommended_actions`, `missing_information`, `confidence` and `confidence_and_limitations`. Check `mode`: `demo` means no AI model ran.

## Reports

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/reports` | W | Generate a report |
| GET | `/reports` | | List, with `q` and `report_type` |
| GET, DELETE | `/reports/{id}` | W to delete | Read or delete |
| GET | `/reports/{id}/pdf` | | Download PDF |
| GET | `/reports/{id}/csv` | | Download CSV |

```json
POST /reports
{ "report_type": "security_overview", "title": null, "days": 30, "incident_id": null, "upload_id": null }
```

Types: `security_overview`, `threat_analysis`, `activity_summary` (use `days`), `incident_investigation` (needs `incident_id`), `log_analysis` (needs `upload_id`).

## Integrations

Provider values: `anthropic`, `openai`, `gemini`, `virustotal`, `abuseipdb`. Keys can be written but never read back.

| Method | Path | Access | Purpose |
|---|---|---|---|
| GET | `/integrations` | | Status of all providers and the ingestion token |
| PUT | `/integrations/{provider}` | A | Set `api_key`, `enabled`, `model` or `clear_key` |
| POST | `/integrations/{provider}/test` | A | Test the connection |
| POST | `/integrations/ingest/token` | A | Create or rotate the token. Shown once |
| DELETE | `/integrations/ingest/token` | A | Revoke the token |
