# Screenshots

These are real captures of the running application. They show labelled synthetic demonstration data, with no real logs, people or credentials. The AI Security Analyst screenshot shows the rule-based demonstration mode, not a real AI model.

| File | Screen |
|---|---|
| [01-sign-in.png](01-sign-in.png) | Sign-in |
| [02-overview.png](02-overview.png) | Main dashboard |
| [03-security-monitoring.png](03-security-monitoring.png) | Security Monitoring |
| [04-event-inspection.png](04-event-inspection.png) | Event inspection panel |
| [05-threat-intelligence.png](05-threat-intelligence.png) | Threat Intelligence |
| [06-log-analysis.png](06-log-analysis.png) | Log Analysis uploads |
| [07-log-results.png](07-log-results.png) | Log Analysis results |
| [08-incidents.png](08-incidents.png) | Incident Management list |
| [09-incident-detail.png](09-incident-detail.png) | Incident detail and timeline |
| [10-ai-analyst.png](10-ai-analyst.png) | AI Security Analyst |
| [11-report.png](11-report.png) | Reports |
| [12-integrations.png](12-integrations.png) | Integrations |
| [13-settings-audit.png](13-settings-audit.png) | Settings and audit log |
| [14-mobile-overview.png](14-mobile-overview.png) | Dashboard at mobile width |

## Regenerating them

`frontend/e2e/screenshots.spec.ts` captures all of these when the Playwright suite runs, using a throwaway database. From `frontend`:

```powershell
npm run test:e2e
```

This overwrites the files in this folder. Review them before committing, and don't add screenshots containing real data, keys or personal information.
