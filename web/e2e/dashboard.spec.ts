import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { fixtureBaseURL, sameOriginBaseURL } from "../playwright.config";
import { installBrowserFixture, xssAssetName, type BrowserRequestRecord } from "./bff-fixtures";

test("authenticated same-origin portfolio keeps browser authority bounded", async ({ page }) => {
  const fixture = await installBrowserFixture(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
  await expect(page.getByText("Authenticated BFF")).toBeVisible();
  await expect(page.getByText("Synthetic organization")).toHaveCount(0);
  await expect(page.getByText("Never treated as GREEN")).toBeVisible();
  await expect(page.getByText("Native signed scans")).toBeVisible();
  await expect(page.getByText("Imported evidence").first()).toBeVisible();

  expect(fixture.deniedExternalURLs).toEqual([]);
  assertNoBrowserAuthority(fixture.requests);
  const storage = await page.evaluate(async () => ({
    local: localStorage.length,
    session: sessionStorage.length,
    serviceWorkers: (await navigator.serviceWorker.getRegistrations()).length,
    indexedDatabases: typeof indexedDB.databases === "function" ? (await indexedDB.databases()).length : 0,
  }));
  expect(storage).toEqual({ local: 0, session: 0, serviceWorkers: 0, indexedDatabases: 0 });
});

test("fixture mode is visibly synthetic and performs no BFF request", async ({ page }) => {
  const requests: string[] = [];
  page.on("request", (request) => requests.push(request.url()));
  await page.goto(fixtureBaseURL);
  await expect(page.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
  await expect(page.getByText("Evaluation fixture")).toBeVisible();
  expect(requests.every((value) => new URL(value).origin === fixtureBaseURL)).toBe(true);
  expect(requests.some((value) => new URL(value).pathname.startsWith("/auth/") || new URL(value).pathname.startsWith("/v1/"))).toBe(false);
});

test("keyboard flow and all three themes pass automated accessibility checks", async ({ page }) => {
  await installBrowserFixture(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();

  await page.keyboard.press("Tab");
  const skipLink = page.getByRole("link", { name: "Skip to main content" });
  await expect(skipLink).toBeFocused();
  await expect(skipLink).toBeVisible();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main-content")).toBeFocused();

  await assertNoAxeViolations(page);
  await page.getByRole("button", { name: "Switch to Light theme" }).click();
  await expect(page.locator("[data-theme=light]")).toBeVisible();
  await assertNoAxeViolations(page);
  await page.getByRole("button", { name: "Switch to High contrast theme" }).click();
  await expect(page.locator("[data-theme=contrast]")).toBeVisible();
  await assertNoAxeViolations(page);
});

test("desktop theme screenshots remain deterministic", async ({ page }) => {
  await installBrowserFixture(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
  await expect(page).toHaveScreenshot("portfolio-dark.png");
  await page.getByRole("button", { name: "Switch to Light theme" }).click();
  await expect(page).toHaveScreenshot("portfolio-light.png");
  await page.getByRole("button", { name: "Switch to High contrast theme" }).click();
  await expect(page).toHaveScreenshot("portfolio-high-contrast.png");
});

test("exact phone viewport reflows without page-level clipping", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await installBrowserFixture(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Cryptographic posture" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const tableRegion = page.getByRole("region", { name: "Scrollable governed asset table" });
  await expect(tableRegion).toBeVisible();
  expect(await tableRegion.evaluate((element) => element.scrollWidth > element.clientWidth)).toBe(true);
  await expect(page).toHaveScreenshot("portfolio-phone-390x844.png");
});

test("algorithm detail preserves typed parameters and accessibility", async ({ page }) => {
  await installBrowserFixture(page);
  await page.goto("/assets/payments-api");
  await expect(page.getByRole("heading", { level: 1, name: "Payments API" })).toBeVisible();
  await expect(page.getByText("RSA", { exact: true })).toBeVisible();
  await expect(page.getByText("Organization policy FAIL")).toBeVisible();
  await expect(page.getByText(/This scoped requirement outcome is separate from PQC/)).toBeVisible();
  await expect(page.getByText(/Key size: 2,048 bits, 3,072 bits/)).toBeVisible();
  await expect(page.getByText(/Estimated strength: 112 bits, 128 bits/)).toBeVisible();
  await expect(page.getByRole("region", { name: "Scrollable cryptographic algorithm table" })).toBeVisible();
  await assertNoAxeViolations(page);
  await expect(page).toHaveScreenshot("asset-algorithm-detail.png");
});

test("npm record comparison is distinct from posture and labels absent evidence", async ({ page }) => {
  await installBrowserFixture(page);
  await page.goto("/assets/payments-api");
  await expect(page.getByRole("heading", { name: "Package record comparison" })).toBeVisible();
  const records = page.getByRole("region", { name: "Scrollable npm package record comparison" });
  await expect(records).toBeVisible();
  await expect(records.getByRole("row", { name: /jose/ })).toContainText("Records agree");
  await expect(page.getByText(/Agreement does not prove a package was installed/)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Organization policy" })).toBeVisible();
  expect(await records.locator("a").count()).toBe(0);
  await assertNoAxeViolations(page);
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(await records.evaluate((element) => element.scrollWidth > element.clientWidth)).toBe(true);
  await assertNoAxeViolations(page);
  await page.goto("/assets/identity-service");
  await expect(page.getByRole("heading", { name: "Package record comparison not recorded" })).toBeVisible();
  await page.goto("/assets/treasury-batch");
  await expect(page.getByRole("heading", { name: "Package record comparison not applicable" })).toBeVisible();
});

test("history comparison and direct relationships preserve bounded browser authority", async ({ page }) => {
  const fixture = await installBrowserFixture(page);
  await page.goto("/assets/payments-api/history");
  await expect(page.getByRole("heading", { level: 1, name: "Scan history and comparison" })).toBeVisible();
  await expect(page.locator('[data-outcome="FAIL"]').first()).toContainText("FAIL");
  await expect(page.getByText("Equivalent acquisition class", { exact: false })).toBeVisible();
  await page.getByRole("combobox", { name: "Baseline evidence" }).selectOption("EXTERNAL_EVIDENCE_IMPORT|fixture-payments-import");
  await expect(page.getByText("Non-equivalent acquisition classes", { exact: false })).toBeVisible();
  await assertNoAxeViolations(page);
  await page.getByRole("link", { name: "Relationships" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Direct asset relationships" })).toBeVisible();
  await expect(page.getByText(/does not traverse the graph/)).toBeVisible();
  await assertNoAxeViolations(page);
  assertNoBrowserAuthority(fixture.requests);
  expect(fixture.requests.some((request) => new URL(request.url).pathname.endsWith("/history/compare"))).toBe(true);
  expect(fixture.requests.some((request) => new URL(request.url).pathname.endsWith("/relationships"))).toBe(true);
});

test("expired session closes before portfolio reads", async ({ page }) => {
  const fixture = await installBrowserFixture(page, "unauthenticated");
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Your session is unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Sign in again" })).toHaveAttribute("href", "/auth/login?return_route=portfolio");
  const bffPaths = fixture.requests.map((request) => new URL(request.url).pathname).filter((path) => path.startsWith("/auth/") || path.startsWith("/v1/"));
  expect(bffPaths.length).toBeGreaterThanOrEqual(1);
  expect(bffPaths.length).toBeLessThanOrEqual(2);
  expect(bffPaths.every((path) => path === "/auth/session")).toBe(true);
});

test("empty, unavailable and invalid responses remain closed states", async ({ browser }) => {
  for (const scenario of ["empty", "unavailable", "invalid-summary"] as const) {
    const context = await browser.newContext({ baseURL: sameOriginBaseURL, serviceWorkers: "block", locale: "en-US", timezoneId: "UTC" });
    const page = await context.newPage();
    await installBrowserFixture(page, scenario);
    await page.goto("/");
    const heading = scenario === "empty" ? "No governed assets" : "Dashboard unavailable";
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
    if (scenario === "empty") await expect(page.getByText("PQCScan does not infer posture from an empty response.")).toBeVisible();
    await context.close();
  }
});

test("target-shaped HTML is rendered only as inert text", async ({ page }) => {
  await installBrowserFixture(page, "xss");
  await page.goto("/");
  await expect(page.getByRole("link", { name: xssAssetName })).toBeVisible();
  await expect(page.locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => Reflect.get(globalThis, "__pqcscan_xss_executed"))).toBeUndefined();
});

function assertNoBrowserAuthority(requests: readonly BrowserRequestRecord[]): void {
  const apiRequests = requests.filter((request) => {
    const path = new URL(request.url).pathname;
    return path.startsWith("/auth/") || path.startsWith("/v1/");
  });
  expect(apiRequests.length).toBeGreaterThan(0);
  for (const request of apiRequests) {
    const url = new URL(request.url);
    expect(url.origin).toBe(sameOriginBaseURL);
    expect(request.method).toBe("GET");
    expect(request.headers["authorization"]).toBeUndefined();
    expect(request.headers["x-organization-id"]).toBeUndefined();
    expect(request.headers["x-user-id"]).toBeUndefined();
    expect(request.headers["x-roles"]).toBeUndefined();
    expect(url.searchParams.has("organization_id")).toBe(false);
  }
}

async function assertNoAxeViolations(page: Page): Promise<void> {
  const result = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const summary = result.violations.map((violation) => ({
    id: violation.id,
    impact: violation.impact,
    help: violation.help,
    targets: violation.nodes.flatMap((node) => node.target.map(String)),
  }));
  expect(summary, JSON.stringify(summary, null, 2)).toEqual([]);
}
