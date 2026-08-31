import playwright from "playwright-core";

const origin = process.env.PQC_RECOVERY_PRIVATE_ORIGIN ?? "";
const publicOrigin = process.env.PQC_RECOVERY_PUBLIC_ORIGIN ?? "";
const browserBinary = process.env.PQC_RECOVERY_BROWSER_BINARY ?? "";
const currentPassword = process.env.PQC_RECOVERY_CURRENT_PASSWORD ?? "";
const newPassword = process.env.PQC_RECOVERY_NEW_PASSWORD ?? "";
const recovery = process.env.PQC_RECOVERY_TOKEN ?? "";
if (!origin.startsWith("https://127.0.0.1:") || !publicOrigin.startsWith("https://127.0.0.1:") ||
    !browserBinary.startsWith("/") || currentPassword.length < 15 || newPassword.length < 15 || recovery.length < 32) {
  throw new Error("production recovery browser configuration is invalid");
}

const browser = await playwright.chromium.launch({ headless: true, executablePath: browserBinary });
async function submit(page, formURL, fields) {
  const response = await page.goto(formURL, { waitUntil: "domcontentloaded", timeout: 10_000 });
  if (response?.status() !== 200) throw new Error("recovery form unavailable");
  for (const [name, value] of Object.entries(fields)) await page.locator(`input[name=${name}]`).fill(value);
  const pending = page.waitForResponse((value) => value.request().method() === "POST", { timeout: 10_000 });
  await page.locator("button[type=submit]").click();
  return (await pending).status();
}
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const begin = await submit(page, `${origin}/__test/recovery/begin`, { current_password: currentPassword });
  const beginReplay = await page.evaluate(async () => (await fetch("/admin/local-managed/recovery/begin", { method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: "form_token=invalid&current_password=invalid" })).status);
  const complete = await submit(page, `${origin}/__test/recovery/complete`, {
    recovery_token: recovery, new_password: newPassword, confirm_password: newPassword,
  });
  const publicDenied = await page.goto(`${publicOrigin}/admin/local-managed/recovery/begin`, { timeout: 10_000 });
  process.stdout.write(JSON.stringify({ begin, beginReplay, complete, publicDenied: publicDenied?.status() ?? 0 }));
  if (begin !== 204 || beginReplay === 204 || complete !== 204 || publicDenied?.status() !== 404) process.exitCode = 1;
} finally {
  await browser.close();
}
