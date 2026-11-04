import { expect, test, type Page } from "@playwright/test";
import path from "node:path";

const SAMPLES = path.resolve(import.meta.dirname, "../../sample_data");
const PASSWORD = "Correct-Horse-42-Battery";
const PAGES = ["/", "/monitoring", "/intel", "/logs", "/incidents", "/analyst", "/reports", "/integrations", "/settings"];

function watchConsole(page: Page) {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().includes("401")) errors.push(message.text());
  });
  page.on("pageerror", (error) => errors.push(error.message));
  return errors;
}

async function demoLogin(page: Page) {
  await page.goto("/login");
  await page.getByRole("button", { name: "Explore the demo workspace" }).click();
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
}

let counter = 0;
async function registerFresh(page: Page, demo = false) {
  const email = `user${Date.now()}${counter++}@example.com`;
  await page.goto("/register");
  await page.getByLabel("Full name").fill("Test Analyst");
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Workspace or company name").fill("E2E Workspace");
  await page.getByLabel("Password").fill(PASSWORD);
  if (!demo) await page.getByRole("switch", { name: "Load demonstration data" }).click();
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  return email;
}

test("protected pages redirect to sign-in", async ({ page }) => {
  for (const route of ["/", "/incidents", "/settings"]) {
    await page.goto(route);
    await expect(page).toHaveURL(/\/login$/);
  }
});

test("register, sign out, sign in, wrong password", async ({ page }) => {
  const email = await registerFresh(page);
  await expect(page.getByText("No security events yet")).toBeVisible();
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("wrong-password-123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText("Incorrect email or password.")).toBeVisible();
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
});

test("weak password shows a clear error", async ({ page }) => {
  await page.goto("/register");
  await page.getByLabel("Full name").fill("A");
  await page.getByLabel("Work email").fill("weak@example.com");
  await page.getByLabel("Workspace or company name").fill("WS");
  await page.locator('input[type="password"]').evaluate((element: HTMLInputElement) => { element.minLength = 0; });
  await page.getByLabel("Password").fill("short1");
  await page.getByRole("button", { name: "Create workspace" }).click();
  await expect(page.getByText(/at least 12 characters/).first()).toBeVisible();
});

test("password reset flow", async ({ page }) => {
  const email = await registerFresh(page);
  await page.getByRole("button", { name: "Log out" }).click();
  await page.getByRole("link", { name: "Forgot password?" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByRole("button", { name: "Send reset code" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByLabel("New password").fill("A-Brand-New-Passphrase-7");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Your password has been changed.")).toBeVisible();
  await page.getByRole("button", { name: "Continue to sign in" }).click();
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill("A-Brand-New-Passphrase-7");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
});

test("every page loads without console errors", async ({ page }) => {
  const errors = watchConsole(page);
  await demoLogin(page);
  for (const route of PAGES) {
    await page.goto(route);
    await page.waitForLoadState("networkidle");
    await expect(page.locator("main")).not.toBeEmpty();
    await expect(page.getByText("This could not be loaded")).toHaveCount(0);
  }
  for (const tab of ["security", "workspace", "team", "assets", "audit"]) {
    await page.goto(`/settings?tab=${tab}`);
    await page.waitForLoadState("networkidle");
    await expect(page.getByText("This could not be loaded")).toHaveCount(0);
  }
  await page.goto("/nonexistent-page");
  await expect(page.getByText("Page not found")).toBeVisible();
  expect(errors).toEqual([]);
});

test("sidebar navigation reaches every section", async ({ page }) => {
  await demoLogin(page);
  const expected: [string, RegExp, string][] = [
    ["Security Monitoring", /\/monitoring/, "Security Monitoring"], ["Threat Intelligence", /\/intel/, "Threat Intelligence"], ["Log Analysis", /\/logs/, "Log Analysis"],
    ["Incident Management", /\/incidents/, "Incident Management"], ["AI Security Analyst", /\/analyst/, "AI Security Analyst"], ["Reports", /\/reports/, "Reports"],
    ["Integrations", /\/integrations/, "Integrations"], ["Settings", /\/settings/, "Settings"], ["Overview", /\/$/, "Security Overview"],
  ];
  for (const [label, url, heading] of expected) {
    await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: label }).click();
    await expect(page).toHaveURL(url);
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
  }
  await page.getByRole("button", { name: "Collapse sidebar" }).click();
  await expect(page.getByRole("button", { name: "Expand sidebar" })).toBeVisible();
  await page.getByRole("button", { name: "Expand sidebar" }).click();
});

test("dashboard shows demo-labelled figures, charts and health", async ({ page }) => {
  await demoLogin(page);
  await expect(page.getByText("This workspace contains synthetic data")).toBeVisible();
  for (const label of ["Total Security Events", "Active Threats", "Critical Incidents", "Protected Assets", "System Security Score"]) {
    await expect(page.locator("main p", { hasText: label }).first()).toBeVisible();
  }
  await expect(page.locator(".recharts-bar-rectangle").first()).toBeVisible();
  await page.getByRole("group", { name: "Time range" }).getByRole("button", { name: "24 hours" }).click();
  await page.getByRole("group", { name: "Time range" }).getByRole("button", { name: "30 days" }).click();
  await expect(page.locator(".recharts-bar-rectangle").first()).toBeVisible();
  await expect(page.getByRole("img", { name: /World map/ })).toBeVisible();
  await expect(page.getByText("Approximate source country")).toBeVisible();
  for (const name of ["API", "Database", "Log ingestion", "AI analysis", "Background processing"]) {
    await expect(page.getByText(name, { exact: true }).first()).toBeVisible();
  }
  await expect(page.getByText("Demo mode")).toBeVisible();
  const api = await page.request.get("/api/v1/dashboard/summary");
  const summary = await api.json();
  await expect(page.getByText(new Intl.NumberFormat("en-GB").format(summary.total_events.current), { exact: true }).first()).toBeVisible();
});

test("recent events: search, filter, sort, inspect", async ({ page }) => {
  await demoLogin(page);
  await page.getByLabel("Search ID, IP, account").fill("203.0.113.45");
  await expect(page.getByRole("button", { name: /Investigate event/ }).first()).toBeVisible();
  await expect(page.locator("tbody tr").first()).toContainText("203.0.113.45");
  await page.getByLabel("Filter by severity").selectOption("critical");
  await expect(page.locator("tbody tr").first()).toContainText("Critical");
  await page.getByRole("button", { name: /Investigate event/ }).first().click();
  await expect(page.getByRole("heading", { name: "Risk assessment" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Recommended next steps" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Related events/ })).toBeVisible();
  await page.getByRole("button", { name: "Close panel" }).click();
  await page.getByLabel("Filter by severity").selectOption("");
  await page.getByLabel("Search ID, IP, account").fill("");
  await page.getByRole("button", { name: "Severity", exact: true }).click();
});

test("monitoring: filters, event status, AI explanation, live feed", async ({ page }) => {
  await demoLogin(page);
  await page.goto("/monitoring");
  await page.getByRole("group", { name: "Time window" }).getByRole("button", { name: "30d" }).click();
  await page.getByLabel("Severity").selectOption("high");
  await expect(page.locator("tbody tr").first()).toContainText("High");
  await page.getByPlaceholder("Search description").fill("no-such-event-anywhere");
  await expect(page.getByText("No events match these filters")).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await page.getByRole("button", { name: /Investigate event/ }).first().click();
  const statusSelect = page.getByRole("dialog").getByLabel("Investigation status");
  await expect(statusSelect).toBeVisible();
  await statusSelect.selectOption((await statusSelect.inputValue()) === "resolved" ? "investigating" : "resolved");
  await expect(page.getByText("Event status updated.")).toBeVisible();
  await page.getByRole("button", { name: /Explain this event|Run again/ }).click();
  await expect(page.getByText(/no AI model used/i)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Confidence and Limitations" })).toBeVisible();
  await page.getByRole("button", { name: "Close panel" }).click();
  await page.getByRole("button", { name: "Inject test event" }).click();
  await expect(page.getByText(/Synthetic event EVT-.* added/)).toBeVisible();
  await expect(page.getByRole("listitem").filter({ hasText: /^EVT-/ }).first()).toBeVisible({ timeout: 12_000 });
});

test("log analysis: upload, results, AI summary, export, rejection", async ({ page }) => {
  await registerFresh(page);
  await page.goto("/logs");
  const input = page.getByTestId("log-file-input");
  await input.setInputFiles({ name: "malware.exe", mimeType: "application/octet-stream", buffer: Buffer.from("MZ") });
  await expect(page.getByText(/unsupported type/)).toBeVisible();
  await input.setInputFiles({ name: "disguised.log", mimeType: "text/plain", buffer: Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03]) });
  await expect(page.getByText(/looks like a Windows executable/)).toBeVisible();

  await input.setInputFiles(path.join(SAMPLES, "ssh_auth.log"));
  await page.getByRole("link", { name: /ssh_auth\.log/ }).click();
  await expect(page.getByText("Records processed")).toBeVisible();
  await expect(page.getByText("Important findings")).toBeVisible();
  await expect(page.getByRole("button", { name: /Successful login after .* failures from 203\.0\.113\.45/ }).first()).toBeVisible();
  await page.getByRole("button", { name: /Successful login after/ }).first().click();
  await expect(page.getByText("Evidence from the file")).toBeVisible();
  await expect(page.getByRole("cell", { name: /203\.0\.113\.45/ }).first()).toBeVisible();
  await page.getByRole("button", { name: "Run analysis" }).click();
  await expect(page.getByText("Unverified hypotheses")).toBeVisible();
  await expect(page.getByText(/no AI model used/i)).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("link", { name: "CSV" }).click();
  expect((await download).suggestedFilename()).toContain("findings.csv");
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page).toHaveURL(/\/logs$/);
  await expect(page.getByText("No logs analysed yet")).toBeVisible();
});

test("all sample formats upload through the interface", async ({ page }) => {
  await registerFresh(page);
  await page.goto("/logs");
  for (const name of ["firewall.csv", "windows_security.json", "nginx_access.log", "security_alerts_cef.txt"]) {
    await page.getByTestId("log-file-input").setInputFiles(path.join(SAMPLES, name));
    await expect(page.getByText(`${name} uploaded`)).toBeVisible();
  }
  // Excludes the "Completed" option in the status filter, so only finished uploads are counted.
  await expect(page.getByText("Completed").and(page.locator(":not(option)"))).toHaveCount(4, { timeout: 20_000 });
});

test("incidents: create, edit, status, assign, notes, link, delete", async ({ page }) => {
  await demoLogin(page);
  await page.goto("/incidents");
  await page.getByRole("button", { name: "Create incident" }).click();
  const form = page.getByRole("dialog");
  await form.getByLabel("Title").fill("E2E incident for testing");
  await form.getByLabel("Description").fill("Created by the end-to-end test.");
  await form.getByLabel("Severity").selectOption("high");
  await page.getByRole("dialog").getByRole("button", { name: "Create incident" }).click();
  await expect(page.getByRole("heading", { name: "E2E incident for testing" })).toBeVisible();

  await page.getByRole("button", { name: "Change status to Investigating" }).or(page.getByRole("button", { name: "Investigating" })).first().click();
  await expect(page.getByText("Status changed from new to investigating")).toBeVisible();
  await page.getByLabel("Assigned analyst").selectOption({ label: "Sam Okafor" });
  await expect(page.getByText("Assigned to Sam Okafor")).toBeVisible();
  await page.getByLabel("New investigation note").fill("Reviewed VPN logs, nothing unusual.");
  await page.getByRole("button", { name: "Add note" }).click();
  await expect(page.getByText("Reviewed VPN logs, nothing unusual.")).toBeVisible();
  await page.getByRole("button", { name: "Link events" }).first().click();
  await page.getByRole("dialog").getByRole("checkbox").first().check();
  await page.getByRole("dialog").getByRole("button", { name: "Link events" }).click();
  await expect(page.getByText(/Linked EVT-/)).toBeVisible();

  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByRole("dialog").getByLabel("Title").fill("E2E incident, renamed");
  await page.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { name: "E2E incident, renamed" })).toBeVisible();
  await page.reload();
  await expect(page.getByText("Reviewed VPN logs, nothing unusual.")).toBeVisible();

  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("heading", { name: "E2E incident, renamed" })).toBeVisible();
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page).toHaveURL(/\/incidents$/);
  await expect(page.getByText("E2E incident, renamed")).toHaveCount(0);
});

test("threat intelligence: invalid input, sample result, real indicator gets no verdict", async ({ page }) => {
  await demoLogin(page);
  await page.goto("/intel");
  await page.getByLabel("Indicator", { exact: true }).fill("definitely not valid");
  await page.getByRole("button", { name: "Analyse" }).click();
  await expect(page.getByText(/Enter a valid IP address/)).toBeVisible();
  await page.getByRole("button", { name: "203.0.113.45" }).click();
  await expect(page.getByText("Sample data, not verified")).toBeVisible();
  await expect(page.getByText(/SAMPLE DATA/)).toBeVisible();
  await page.getByLabel("Indicator", { exact: true }).fill("8.8.8.8");
  await page.getByRole("button", { name: "Analyse" }).click();
  await expect(page.getByText("Local checks only", { exact: true })).toBeVisible();
  await expect(page.getByText(/No threat intelligence provider is configured/)).toBeVisible();
  await page.getByRole("tab", { name: "Indicator database" }).click();
  await page.getByRole("button", { name: "Add indicator" }).click();
  const value = `e2e-${Date.now()}.example`;
  await page.getByRole("dialog").getByLabel("Type").selectOption("domain");
  await page.getByRole("dialog").getByLabel("Value").fill(value);
  await page.getByRole("dialog").getByRole("button", { name: "Add indicator" }).click();
  await expect(page.getByText(value)).toBeVisible();
  await page.getByRole("button", { name: `Delete ${value}` }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText(value)).toHaveCount(0);
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.getByText("8.8.8.8").first()).toBeVisible();
});

test("AI analyst: demo notice, six sections, context, persistence", async ({ page }) => {
  await demoLogin(page);
  await page.goto("/analyst");
  await expect(page.getByText("Demonstration mode: no AI model is connected")).toBeVisible();
  await page.getByRole("button", { name: "New investigation" }).first().click();
  await page.getByRole("button", { name: "Attach context" }).click();
  await page.getByLabel("Record").selectOption({ index: 1 });
  await page.getByRole("button", { name: "Attach", exact: true }).click();
  await expect(page.getByText("Context attached.")).toBeVisible();
  await page.getByLabel("Your question").fill("Summarise this security incident.");
  await page.getByRole("button", { name: "Send" }).click();
  for (const title of ["Summary", "Evidence", "Risk Assessment", "Possible Explanation", "Recommended Actions", "Confidence and Limitations"]) {
    await expect(page.getByRole("heading", { name: title, exact: true }).first()).toBeVisible();
  }
  await expect(page.getByText(/no AI model used/i).first()).toBeVisible();
  await page.reload();
  await expect(page.getByText("Summarise this security incident.").first()).toBeVisible();
});

test("reports: generate, view and download PDF and CSV", async ({ page }) => {
  await demoLogin(page);
  await page.goto("/reports");
  await page.getByRole("button", { name: "Generate report" }).click();
  await expect(page.getByRole("heading", { name: "Executive summary" })).toBeVisible();
  await expect(page.getByText(/contains synthetic demonstration data/).first()).toBeVisible();
  for (const [link, extension] of [["PDF", "pdf"], ["CSV", "csv"]]) {
    const download = page.waitForEvent("download");
    await page.getByRole("link", { name: link }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(new RegExp(`\\.${extension}$`));
    const stream = await file.createReadStream();
    const chunks: Buffer[] = [];
    for await (const chunk of stream) chunks.push(chunk as Buffer);
    const body = Buffer.concat(chunks);
    if (extension === "pdf") expect(body.subarray(0, 4).toString()).toBe("%PDF");
    else expect(body.toString()).toContain("executive_summary");
  }
  await page.goto("/reports");
  await page.getByLabel("Incident Investigation").check();
  await expect(page.getByRole("button", { name: "Generate report" })).toBeDisabled();
  await page.getByLabel("Incident", { exact: true }).selectOption({ index: 1 });
  await page.getByRole("button", { name: "Generate report" }).click();
  await expect(page.getByRole("heading", { name: "Activity timeline" })).toBeVisible();
});

test("integrations and settings work and never reveal keys", async ({ page }) => {
  await registerFresh(page);
  await page.goto("/integrations");
  const secret = "test-key-that-must-not-come-back-9876";
  const card = page.locator("section").filter({ hasText: "VirusTotal" }).first();
  await card.getByLabel("API key").first().fill(secret);
  await card.getByRole("button", { name: "Save" }).first().click();
  await expect(page.getByText("VirusTotal updated.")).toBeVisible();
  await expect(page.getByText("...9876")).toBeVisible();
  const response = await page.request.get("/api/v1/integrations");
  expect(await response.text()).not.toContain(secret);
  await page.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByText("This is the only time the token is shown.")).toBeVisible();
  const token = await page.getByRole("dialog").locator("code").innerText();
  await page.getByRole("button", { name: "I have saved it" }).click();
  const ingested = await page.request.post("/api/v1/ingest/events", { headers: { "X-API-Key": token }, data: { events: [{ source: "e2e", category: "Network", event_type: "network.denied", severity: "high", description: "Real ingested event", source_ip: "198.51.100.7" }] } });
  expect(ingested.status()).toBe(202);
  await page.goto("/monitoring");
  await expect(page.locator("tbody tr").first()).toContainText("198.51.100.7");
  await expect(page.locator("tbody tr").first().getByText("Demo")).toHaveCount(0);

  await page.goto("/settings?tab=workspace");
  await page.getByLabel("Workspace or company name").fill("Renamed Workspace");
  await page.getByRole("button", { name: "Save workspace" }).click();
  await expect(page.getByText("Workspace updated.")).toBeVisible();
  await page.goto("/settings?tab=team");
  await page.getByRole("button", { name: "Add member" }).click();
  await page.getByRole("dialog").getByLabel("Full name").fill("New Member");
  await page.getByRole("dialog").getByLabel("Email").fill(`member${Date.now()}@example.com`);
  await page.getByRole("dialog").getByRole("button", { name: "Add member" }).click();
  await expect(page.getByText("Share this temporary password securely")).toBeVisible();
  await page.getByRole("button", { name: "Done" }).click();
  await page.goto("/settings?tab=assets");
  await page.getByRole("button", { name: "Add asset" }).click();
  await page.getByRole("dialog").getByLabel("Name").fill("e2e-host");
  await page.getByRole("dialog").getByLabel("IP address").fill("10.1.1.1");
  await page.getByRole("button", { name: "Save asset" }).click();
  await expect(page.getByText("Asset added.")).toBeVisible();
  await page.goto("/settings?tab=audit");
  await expect(page.getByText("asset.created")).toBeVisible();
  await page.getByPlaceholder("Filter by action").fill("integration");
  await expect(page.getByText("integration.updated")).toBeVisible();
  await page.goto("/settings?tab=workspace");
  await page.getByRole("button", { name: "Load demonstration data" }).click();
  await expect(page.getByText("Demonstration data loaded.")).toBeVisible();
  await expect(page.getByText("This workspace contains synthetic data")).toBeVisible();
  await page.getByRole("button", { name: "Remove demonstration data" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Demonstration data removed.")).toBeVisible();
  await page.goto("/monitoring");
  await expect(page.locator("tbody tr")).toHaveCount(1);
});

test("global search and notifications", async ({ page }) => {
  await demoLogin(page);
  await page.keyboard.press("Control+k");
  await page.getByRole("textbox", { name: "Global search" }).fill("bastion");
  await page.getByRole("dialog").getByRole("button", { name: /Suspected credential compromise/ }).click();
  await expect(page).toHaveURL(/\/incidents\//);
  await page.getByRole("button", { name: /Notifications/ }).click();
  await expect(page.getByRole("heading", { name: "Notifications" })).toBeVisible();
  await page.getByRole("button", { name: "Mark all read" }).click();
  await expect(page.getByRole("button", { name: "Notifications", exact: true })).toBeVisible();
});

test("user data is isolated between workspaces in the browser", async ({ page, browser }) => {
  await demoLogin(page);
  const incidents = await (await page.request.get("/api/v1/incidents")).json();
  const id = incidents.items[0].id;
  const other = await browser.newContext({ baseURL: "http://127.0.0.1:8100" });
  const otherPage = await other.newPage();
  await registerFresh(otherPage);
  await otherPage.goto(`/incidents/${id}`);
  await expect(otherPage.getByText("Incident not found.")).toBeVisible();
  await other.close();
});

for (const [label, width, height] of [["mobile", 390, 844], ["tablet", 820, 1100], ["laptop", 1280, 800]] as const) {
  test(`no horizontal page overflow on ${label}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await demoLogin(page);
    for (const route of PAGES) {
      await page.goto(route);
      await page.waitForLoadState("networkidle");
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      expect(overflow, `${route} overflows by ${overflow}px`).toBeLessThanOrEqual(0);
    }
    if (label === "mobile") {
      await page.goto("/");
      await page.getByRole("button", { name: "Open menu" }).click();
      await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Reports" }).click();
      await expect(page).toHaveURL(/\/reports/);
    }
  });
}
