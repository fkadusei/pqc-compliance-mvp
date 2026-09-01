import playwright from "playwright-core";

const origin = process.env.PQC_ACTIVATION_PRIVATE_ORIGIN ?? "";
const publicOrigin = process.env.PQC_ACTIVATION_PUBLIC_ORIGIN ?? "";
const browserBinary = process.env.PQC_ACTIVATION_BROWSER_BINARY ?? "";
const token = process.env.PQC_ACTIVATION_TOKEN ?? "";
if (!origin.startsWith("https://127.0.0.1:") || !publicOrigin.startsWith("https://127.0.0.1:") ||
    !browserBinary.startsWith("/") || token.length < 32) {
  throw new Error("production activation browser configuration is invalid");
}

const browser = await playwright.chromium.launch({ headless: true, executablePath: browserBinary });
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const form = await page.goto(`${origin}/__test/activation`, { waitUntil: "domcontentloaded", timeout: 10_000 });
  if (form?.status() !== 200) throw new Error("activation form unavailable");
  await page.locator("input[name=activation_token]").fill(token);
  const pending = page.waitForResponse((value) => value.request().method() === "POST", { timeout: 10_000 });
  await page.locator("button[type=submit]").click();
  const activation = (await pending).status();
	const replayForm = await page.goto(`${origin}/__test/activation`, { waitUntil: "domcontentloaded", timeout: 10_000 });
	if (replayForm?.status() !== 200) throw new Error("activation replay form unavailable");
	await page.locator("input[name=activation_token]").fill(token);
	const replayPending = page.waitForResponse((value) => value.request().method() === "POST", { timeout: 10_000 });
	await page.locator("button[type=submit]").click();
	const replay = (await replayPending).status();
  const publicDenied = await page.goto(`${publicOrigin}/setup/production-identity/activate`, { timeout: 10_000 });
  process.stdout.write(JSON.stringify({ activation, replay, publicDenied: publicDenied?.status() ?? 0 }));
  if (activation !== 204 || replay !== 401 || publicDenied?.status() !== 404) process.exitCode = 1;
} finally {
  await browser.close();
}
