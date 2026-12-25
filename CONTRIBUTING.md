# Contributing

Thank you for your interest in SentinelCore AI. The project is released under the [MIT License](LICENSE), and contributions are accepted under the same licence. Please open an issue to discuss your idea before starting significant work.

**Security problems:** please don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## Set up

1. Fork the repository on GitHub, then clone your fork, replacing `YOUR-USERNAME`:

   ```bash
   git clone https://github.com/YOUR-USERNAME/sentinelcore-ai.git
   cd sentinelcore-ai
   ```

2. Run `.\setup.bat` on Windows or `./setup.command` on macOS and Linux. See [docs/INSTALLATION.md](docs/INSTALLATION.md).

3. Start with hot reload using `.\start.bat dev` or `./start.command dev`.

## Make a change

1. Create a branch from `main`:

   ```bash
   git checkout -b feature/short-description
   ```

2. Read the product rules and common tasks in [INSTRUCTION.md](INSTRUCTION.md). In particular:
   - Scope every query to the workspace, and add new routes to `tests/test_isolation.py`.
   - Never fabricate statistics, evidence or verdicts.
   - Label synthetic data and non-AI output.
   - Treat log content as hostile input.
   - Keep secrets on the backend.

3. Add or update tests, and update the documentation for anything users or developers will notice.

4. For a schema change, generate a migration as described in [INSTRUCTION.md](INSTRUCTION.md#common-tasks).

## Test

Run these before opening a pull request. Commands are shown for Windows. On macOS and Linux use `.venv/bin/python`.

From `backend`:

```powershell
.venv\Scripts\python -m ruff check app tests
.venv\Scripts\python -m bandit -q -r app -ll
.venv\Scripts\python -m pytest
```

From `frontend`:

```powershell
npm run build
npm test
npm run test:e2e
```

The end-to-end suite regenerates `docs/screenshots`. Only commit those images if your change affects them.

Tests use their own environment and throwaway databases, so your `.env`, data and API keys are not used. Never add real keys, passwords, logs or personal data, including in tests and screenshots.

## Submit a pull request

1. Push your branch to your fork:

   ```bash
   git push -u origin feature/short-description
   ```

2. Open a pull request against `main` on GitHub.

3. In the description, explain:
   - what changed and why
   - how you tested it, including anything you could not test
   - any screenshots for visual changes, using synthetic data only

Keep pull requests focused on one change, and add an entry to [CHANGELOG.md](CHANGELOG.md) under **Unreleased**.
