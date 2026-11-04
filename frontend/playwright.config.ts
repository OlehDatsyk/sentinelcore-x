import { defineConfig } from "@playwright/test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

const windows = process.platform === "win32";
const python = path.resolve(import.meta.dirname, "../backend/.venv", windows ? "Scripts/python.exe" : "bin/python");
const data = mkdtempSync(path.join(tmpdir(), "sentinelcore-e2e-"));
const port = 8100;

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  outputDir: "test-results",
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    viewport: { width: 1440, height: 900 },
    // Uses the Edge already on Windows, or set PW_CHANNEL=chromium after `npx playwright install chromium`.
    channel: process.env.PW_CHANNEL ?? (windows ? "msedge" : "chromium"),
    trace: "retain-on-failure",
  },
  webServer: {
    // A throwaway database, so tests never touch a developer's data or API keys.
    command: `"${python}" -m alembic upgrade head && "${python}" -m uvicorn app.main:app --host 127.0.0.1 --port ${port}`,
    cwd: path.resolve(import.meta.dirname, "../backend"),
    url: `http://127.0.0.1:${port}/healthz`,
    reuseExistingServer: false,
    timeout: 120_000,
    env: {
      ENVIRONMENT: "development",
      SECRET_KEY: "e2e-only-secret-key-not-used-anywhere-else-000",
      DATABASE_URL: `sqlite:///${path.join(data, "e2e.db").replace(/\\/g, "/")}`,
      DATA_DIR: data,
      RATE_LIMIT_ENABLED: "false",
      EXPOSE_RESET_TOKEN: "true",
      AI_PROVIDER: "none",
      ANTHROPIC_API_KEY: "",
      OPENAI_API_KEY: "",
      GEMINI_API_KEY: "",
      VIRUSTOTAL_API_KEY: "",
      ABUSEIPDB_API_KEY: "",
    },
  },
});
