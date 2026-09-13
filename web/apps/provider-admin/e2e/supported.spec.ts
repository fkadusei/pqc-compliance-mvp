import { expect, test } from "@playwright/test";

test("private provider administration preserves its contract across supported engines", async ({ page, browserName }) => {
  test.setTimeout(browserName === "webkit" ? 90_000 : 45_000);
  await page.emulateMedia({ reducedMotion: "reduce" });
  const writes: string[] = [];
  page.on("request", (request) => { if (request.method() !== "GET") writes.push(request.method()); });
  await page.goto("/");
  await expect(page.getByText("Synthetic preview — no live tenant data")).toBeVisible();
  await expect(page.getByRole("region", { name: "Current authentication binding" })).toContainText("Managed local");
  await page.getByRole("button", { name: /Corporate identity/ }).click();
  await expect(page.getByText(/Deployment runtime: Available/)).toBeVisible();
  await expect(page.getByText("https://identity.example.test")).toBeVisible();
  await expect(page.getByRole("link", { name: /identity.example/ })).toHaveCount(0);

  await page.getByRole("button", { name: "Edit policy" }).click();
  await page.getByLabel("Maximum authentication age (minutes)").fill("10");
  await page.getByRole("button", { name: "Review policy change" }).click();
  await expect(page.getByText(/Active proposals/)).toContainText("1");
  await page.getByRole("button", { name: "Withdraw proposal" }).click();
  await expect(page.getByText(/Active proposals/)).toContainText("0");

  await page.getByRole("button", { name: "Add provider candidate" }).click();
  await page.getByLabel("Protocol").selectOption("ldap_v1");
  await page.getByLabel("Display name", { exact: true }).fill("Supported browser LDAP");
  await page.getByLabel(/^Provider ID/).fill("supported-browser-ldap");
  await page.getByLabel(/^Directory endpoint/).fill("ldaps://ldap.example.test:636");
  await page.getByLabel("Certificate server name").fill("ldap.example.test");
  await page.getByLabel("Base DN").fill("dc=example,dc=test");
  await page.getByLabel(/^Stable LDAP group entryUUID/).fill("550e8400-e29b-41d4-a716-446655440000");
  await page.getByLabel(/^Public trust reference/).fill("trust:supported-browser-ldap:v1");
  await page.getByLabel(/^Service credential custody reference/).fill("custody:supported-browser-ldap:v1");
  await expect(page.locator('input[type="password"], textarea')).toHaveCount(0);
  await page.getByRole("button", { name: "Review candidate" }).click();
  await expect(page.getByRole("region", { name: "Create candidate confirmation" })).toContainText("ldaps://ldap.example.test:636");

  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  expect(writes).toEqual([]);
});
