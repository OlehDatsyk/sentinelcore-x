# Architecture

SentinelCore AI is a modular monolith: one FastAPI process serves the API and the built React app, with a relational database and a small in-process job pool. That is deliberately simple. It suits the target users and a one-command install, and the seams for scaling out are identified below.

```mermaid
flowchart TB
  subgraph Client
    SPA["React SPA"]
    Sensor["Your tools"]
  end
  subgraph App["FastAPI process"]
    MW["Middleware: rate limit, CSRF, headers, body size"]
    Routers["Routers: auth, events, logs, incidents, intel, ai, reports, integrations"]
    Services["Services: parser, detections, metrics, reports, intel, ai"]
    Pool["Worker pool and maintenance thread"]
  end
  DB[("SQLite or PostgreSQL")]
  Disk["Temporary upload storage"]
  Ext["AI and threat intelligence providers"]
  SPA --> MW
  Sensor --> MW
  MW --> Routers --> Services --> DB
  Routers --> Disk
  Disk --> Pool --> DB
  Services --> Ext
```

## Communication

| From | To | How |
|---|---|---|
| Browser | Backend | Same-origin JSON over HTTP, with an HttpOnly session cookie and a CSRF header. In development, Vite on port 5173 forwards `/api` to port 8000 |
| Your tools | Backend | `POST /api/v1/ingest/events` with an `X-API-Key` token |
| Backend | Database | SQLAlchemy, on SQLite or PostgreSQL |
| Backend | AI providers | HTTPS, through the official Anthropic SDK or direct HTTP for OpenAI and Gemini. Never called from the browser |
| Backend | VirusTotal, AbuseIPDB | HTTPS to fixed endpoints |
| Backend | Mail server | SMTP with verified STARTTLS, for password reset codes |

Live connections to the AI providers, threat intelligence services and mail servers have only been tested against simulated responses so far.

## Request flow

1. Middleware applies the global rate limit, the CSRF header check and body size limits, then adds security headers to every response.
2. Dependencies resolve the session cookie to a user and check the role.
3. The router validates input with Pydantic, and scopes every query to the user's workspace.
4. The response passes through an explicit Pydantic model, so sensitive columns cannot leak by default.

## Log processing

```mermaid
sequenceDiagram
  participant U as Browser
  participant A as API
  participant W as Worker
  participant D as Database
  U->>A: POST /logs/uploads (progress shown client-side)
  A->>A: Check name, extension, size, signature and text content
  A->>D: Create upload (queued)
  A-->>U: 202 Accepted
  A->>W: Queue job
  W->>W: Decode, parse and normalise records
  W->>W: Run detections
  W->>D: Store results and events, set completed
  W->>W: Delete the raw file
  U->>A: Poll status until finished
```

The API checks the first 64 KB before accepting a file, and the worker validates the whole file again. Failures are stored as a safe message on the upload. Internals go only to the server log.

**Detections and thresholds:**

| Detection | Rule |
|---|---|
| Repeated authentication failures | 10 or more from one source within 10 minutes |
| Many accounts | Failures for 5 or more usernames from one source |
| Success after failures | A login after 5 or more failures from that source within 30 minutes |
| Many destination ports | 15 or more distinct ports from one source within 10 minutes |
| Web attack patterns | SQL injection, XSS, traversal, command injection and sensitive file signatures, on web requests only |
| Observations | Privilege use, malware terminology, source-rated severity, and a dominant source |

## AI design

```
Router -> service.py -> context.py (workspace-scoped data retrieval)
                     -> providers.py (Anthropic, OpenAI, Gemini), or demo.py
                     -> Pydantic validation of the structured output
```

- **Retrieval.** `build_context` gathers the attached event, incident or upload, plus any event IDs, incident IDs and IP addresses named in the question. With none of those, it uses recent open high-severity activity. All queries are scoped to the workspace, and sizes are capped.
- **Prompt injection defence.** Workspace data goes in a delimited block that is labelled as untrusted. The system prompt tells the model to report embedded instructions, not follow them. The model has no tools, so it can only return text, which is validated against a schema and rendered as plain text.
- **Failures.** Timeouts, authentication errors, rate limits, refusals, truncation and invalid output all map to `AIError`. They produce a clear message with retry, and nothing is saved as analysis.
- **Provider selection.** Workspace preference, then `AI_PROVIDER`, then the first provider with a key. Workspace keys take priority over environment keys.
- **Demonstration mode.** `demo.py` applies fixed rules to real workspace records and always says no model ran.

## Data model

```mermaid
erDiagram
  WORKSPACE ||--o{ USER : has
  WORKSPACE ||--o{ SECURITY_EVENT : owns
  WORKSPACE ||--o{ INCIDENT : owns
  WORKSPACE ||--o{ LOG_UPLOAD : owns
  WORKSPACE ||--o{ THREAT_INDICATOR : owns
  WORKSPACE ||--o{ INDICATOR_LOOKUP : owns
  WORKSPACE ||--o{ ASSET : owns
  WORKSPACE ||--o{ REPORT : owns
  WORKSPACE ||--o{ AUDIT_LOG : records
  WORKSPACE ||--o{ INTEGRATION : configures
  USER ||--o{ USER_SESSION : has
  USER ||--o{ PASSWORD_RESET_TOKEN : has
  USER ||--o{ AI_CONVERSATION : owns
  AI_CONVERSATION ||--o{ AI_MESSAGE : contains
  LOG_UPLOAD ||--o| LOG_ANALYSIS_RESULT : produces
  LOG_UPLOAD ||--o{ SECURITY_EVENT : creates
  INCIDENT ||--o{ INCIDENT_NOTE : has
  INCIDENT ||--o{ INCIDENT_ACTIVITY : has
  INCIDENT }o--o{ SECURITY_EVENT : links
  WORKSPACE ||--o{ AI_ANALYSIS_RESULT : stores
```

Conventions: UUID primary keys, human-readable references such as `EVT-` and `INC-` unique per workspace, UTC timestamps through `UTCDateTime`, check constraints on enumerated values, composite indexes on common workspace queries, and cascading deletes from the workspace. `is_demo` marks synthetic rows.

## Decisions

| Decision | Reason | Trade-off |
|---|---|---|
| SQLite default, PostgreSQL supported | Zero-configuration install on Windows. Both pass the same tests | SQLite has one writer at a time, so production should use PostgreSQL |
| Server-side sessions | Immediate revocation, and no token in JavaScript | A database read per request |
| Monolith with thread pool | Simple to run and understand | One process, as below |
| Direct HTTP for OpenAI and Gemini, SDK for Anthropic | Fewer dependencies, while using the official SDK for the primary provider | Two client styles |
| Dashboard aggregation in Python | Identical on both databases | Slower at very large volumes, where SQL rollups would be better |
| Reports as stored snapshots | A report stays stable as evidence | Content does not update, so generate a new one |
| Offline map data | No third-party requests, which keeps the CSP strict | Low-resolution map |

## Scaling path

These are in-process, and limit deployment to one worker:

- **Rate limiter** (`security.py`): move to Redis.
- **Job queue** (`worker.py`): move to a real queue, with uploads in shared storage.
- **Maintenance loop** (`worker.py`): move to a scheduled job.
- **AI health tracking** (`ai/service.py`): move to shared state.

For high event volumes, move dashboard aggregation into SQL and partition `security_events` by time.
