# Security

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting: on the repository's **Security** tab, choose **Report a vulnerability**.

Include the affected version, steps to reproduce, and the impact you expect. Only test against your own installation, never against someone else's, and don't access data that isn't yours. As this is an independently maintained project, there is no guaranteed response time or bug bounty.

## Intended use

SentinelCore AI is for defensive cybersecurity analysis, education and authorised security investigations. It is not a certified security product, and it does not replace professional security operations.

## Status

This project has automated security tests and dependency scanning, but **it has not had an independent security review or penetration test**. Have one done before using it with sensitive production data.

## Controls

| Area | Implementation |
|---|---|
| Passwords | Argon2id. Minimum 12 characters, with letters and a number or symbol |
| Sessions | Random 256-bit tokens, stored only as SHA-256 hashes. Cookies are `HttpOnly`, `SameSite=Lax`, and `Secure` in production. 2-hour idle and 24-hour absolute expiry. Users can view and revoke sessions |
| Credential changes | A password reset or change revokes other sessions. Reset codes are hashed, single use and expire in 30 minutes |
| Login abuse | Limits per IP and per account, lockout after 5 failures, identical responses for unknown accounts and wrong passwords, and uniform password checking time |
| Authorisation | Enforced on the backend. Every query is scoped to the workspace, and another tenant's record returns 404. Roles are owner, admin, analyst and viewer. AI conversations are private to their author |
| CSRF | `SameSite` cookies, plus a required custom header on all state-changing requests |
| CORS | Explicit origin allowlist with credentials. Same-origin in the default deployment |
| Headers | `Content-Security-Policy` (no inline scripts, no third-party origins, `frame-ancestors 'none'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, HSTS with HTTPS, and `Cache-Control: no-store` on the API |
| Input | Pydantic validation on every request. Sort columns are allowlisted. Validation errors never echo submitted values |
| SQL injection | SQLAlchemy parameterised queries only, with `LIKE` wildcards escaped |
| Output encoding | React escaping everywhere, and no raw HTML rendering. PDF text is escaped. CSV cells are protected from formula injection |
| Errors | Generic messages with a request ID. Details go only to the server log |
| Secrets | Environment variables, or Fernet-encrypted per-workspace values. Keys are write-only through the API, with only a 4-character hint shown. Ingestion tokens are shown once and stored hashed |
| Audit | Authentication, data changes, exports, AI use, lookups and integration changes are logged with actor and IP. Secrets are never recorded |
| Rate limiting | Global per IP, plus limits on authentication, AI, intel, uploads, exports and reports |
| Production guards | The app refuses to start with a weak `SECRET_KEY` or exposed reset codes, forces secure cookies, disables API docs and turns off demo sign-in by default |
| Retention | Real events older than the workspace's retention period are deleted automatically |

## File uploads

Uploaded files are data, and nothing ever executes them.

- Extension allowlist: `.log`, `.txt`, `.csv`, `.json`
- Size limit enforced while streaming (25 MB by default), plus a record limit
- Rejects known executable and archive signatures, null bytes and high control-character content, whatever the file extension says
- The stored path is a generated UUID outside any served directory, so a crafted filename has no effect. The original name is sanitised and used only for display
- Parsers read text only. JSON depth errors are handled, and regular expressions run on length-limited lines
- The raw file is deleted when processing ends

## AI

- API keys are used only on the backend.
- Log content may contain text written by an attacker. It is sent inside a delimited block marked as untrusted, the model has no tools, and output must match a schema and is rendered as plain text.
- **Data sharing.** When an AI provider is configured, the question and relevant workspace records, possibly including IP addresses, usernames and log lines, are sent to that provider. Check this against your data policies. Demonstration mode sends nothing externally.
- AI output can be wrong. The product labels it and tells users to verify it.

## Threat intelligence

Indicators are sent only to the fixed VirusTotal and AbuseIPDB endpoints. SentinelCore never fetches or resolves a submitted URL or domain, so lookups cannot be used for server-side request forgery. Note that indicators are shared with those providers when they are configured.

## Known limitations

- No multi-factor authentication or SSO yet. Add MFA before exposing an instance to the internet.
- Email changes are not supported, and team members start with a temporary password, without a forced change.
- Registration reveals whether an email is already in use. Set `REGISTRATION_ENABLED=false` on private deployments.
- Rate limits are per process and reset on restart.
- `TRUST_PROXY_HEADERS` must only be enabled behind one reverse proxy you control that appends to `X-Forwarded-For`, or clients can spoof their IP. The last entry is used, so several proxies would make clients share one rate limit.
- The setup scripts set `EXPOSE_RESET_TOKEN=true` in the local `.env`, so password reset codes appear on screen. This suits the default `127.0.0.1` binding, but anyone who can reach such a server could reset any account. Never expose a development instance to a network. Production refuses to start with this setting.
- The password reset response is identical whether or not an account exists, but sending email happens during the request, so response time could reveal an account when SMTP is configured.
- An attacker who knows an email address can temporarily lock that account by failing sign-in repeatedly.
- With no `.env` and no `SECRET_KEY`, development mode falls back to a public default key. The setup scripts generate a real one, and production refuses to start with the default.
- Python dependencies use version ranges rather than a lockfile, so a new install can pick up newer versions than those tested. Run `pip-audit` regularly.
- The Content Security Policy allows inline styles, which the charts need. It does not allow inline scripts.
- SQLite databases are not encrypted at rest. Use disk encryption or managed PostgreSQL for sensitive data.
- Anyone who gets `SECRET_KEY` can decrypt stored integration keys unless `ENCRYPTION_KEY` is set separately. Rotating either key makes stored keys unreadable, and they must be re-entered.
- The demo workspace uses one-click sign-in as its owner. It is intended for local use. Keep it off on shared deployments.

## Checks

From `backend`:

```powershell
.venv\Scripts\python -m pip_audit -r requirements.txt
.venv\Scripts\python -m bandit -q -r app -ll
```

From `frontend`:

```powershell
npm audit
```

The CI workflow in `.github/workflows/ci.yml` is set up to run these together with the test suites, but has not been run yet. The tests also cover tenant isolation, upload rejection, CSRF, CORS, headers, lockout, rate limiting, formula injection and secret exposure.

## If a secret is exposed

Removing a secret from the current files is not enough, because it stays in Git history and may already have been copied.

1. **Rotate it first.** Revoke the key with the provider, or change the password, and issue a new one. Rotating `SECRET_KEY` signs nothing out by itself, but stored integration keys must be re-entered.
2. Check the provider's usage logs for activity you don't recognise.
3. Remove it from history with a tool such as `git filter-repo`, then force-push, and ask GitHub Support to purge cached views if needed.
