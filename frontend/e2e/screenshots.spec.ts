import { expect, test, type Page } from "@playwright/test";
import path from "node:path";

/** Captures the screenshots in docs/screenshots. Run with: npx playwright test screenshots */
const OUT = path.resolve(import.meta.dirname, "../../docs/screenshots");

/** Grows the viewport to the page height for full captures, so the fixed sidebar spans the whole image. */
async function shot(page: Page, name: string, fullPage = true) {
  const original = page.viewportSize()!;
  if (fullPage) {
    const height = await page.evaluate(() => document.documentElement.scrollHeight);
    await page.setViewportSize({ width: original.width, height: Math.max(height, original.height) });
    await page.waitForTimeout(350);
  }
  await page.screenshot({ path: path.join(OUT, `${name}.png`) });
  await page.setViewportSize(original);
}

test("capture screenshots", async ({ page }) => {
  test.setTimeout(180_000);
  await page.goto("/login");
  await expect(page.getByRole("button", { name: "Explore the demo workspace" })).toBeVisible();
  await shot(page, "01-sign-in", false);
  await page.getByRole("button", { name: "Explore the demo workspace" }).click();
  await expect(page.getByRole("heading", { name: "Security Overview" })).toBeVisible();
  await page.waitForLoadState("networkidle");
  await expect(page.locator(".recharts-bar-rectangle").first()).toBeVisible();
  await page.waitForTimeout(600);
  await shot(page, "02-overview");

  await page.goto("/monitoring");
  await page.waitForLoadState("networkidle");
  await page.getByRole("button", { name: "Inject test event" }).click();
  await expect(page.getByRole("listitem").filter({ hasText: /^EVT-/ }).first()).toBeVisible({ timeout: 12_000 });
  await page.waitForTimeout(1800);
  await shot(page, "03-security-monitoring", false);
  await page.getByPlaceholder("Search description").fill("Successful login as svc_backup");
  await page.getByRole("group", { name: "Time window" }).getByRole("button", { name: "All" }).click();
  await expect(page.getByText(/^1-1 of 1$/)).toBeVisible();
  await page.getByRole("button", { name: /Investigate event/ }).first().click();
  await page.getByRole("button", { name: /Explain this event|Run again/ }).click();
  await expect(page.getByRole("heading", { name: "Confidence and Limitations" })).toBeVisible();
  await page.waitForTimeout(400);
  await shot(page, "04-event-inspection", false);

  await page.goto("/intel");
  await page.getByRole("button", { name: "203.0.113.45" }).click();
  await expect(page.getByText("Sample data, not verified")).toBeVisible();
  await shot(page, "05-threat-intelligence");

  await page.goto("/logs");
  await page.waitForLoadState("networkidle");
  await shot(page, "06-log-analysis", false);
  await page.getByRole("link", { name: /demo_ssh_auth/ }).click();
  await expect(page.getByText("Important findings")).toBeVisible();
  await page.getByRole("button", { name: /Successful login after/ }).first().click();
  await page.waitForTimeout(500);
  await shot(page, "07-log-results");

  await page.goto("/incidents");
  await page.waitForLoadState("networkidle");
  await shot(page, "08-incidents", false);
  await page.getByText("Suspected credential compromise").click();
  await expect(page.getByText("Activity timeline")).toBeVisible();
  await shot(page, "09-incident-detail");

  await page.goto("/analyst");
  await expect(page.getByRole("heading", { name: "Confidence and Limitations" })).toBeVisible();
  await page.waitForTimeout(400);
  await shot(page, "10-ai-analyst", false);

  await page.goto("/reports");
  await page.getByRole("button", { name: "Generate report" }).click();
  await expect(page.getByRole("heading", { name: "Executive summary" })).toBeVisible();
  await shot(page, "11-report");

  await page.goto("/integrations");
  await page.waitForLoadState("networkidle");
  await shot(page, "12-integrations");

  await page.goto("/settings?tab=audit");
  await page.waitForLoadState("networkidle");
  await shot(page, "13-settings-audit", false);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(500);
  await shot(page, "14-mobile-overview", false);
});
