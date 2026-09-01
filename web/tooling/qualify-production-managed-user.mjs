import playwright from "playwright-core";

const origin = process.env.PQC_MANAGED_USER_ORIGIN ?? "";
const browserBinary = process.env.PQC_MANAGED_USER_BROWSER_BINARY ?? "";
const capability = process.env.PQC_MANAGED_USER_ACTIVATION ?? "";
const password = process.env.PQC_MANAGED_USER_PASSWORD ?? "";
if (!origin.startsWith("https://127.0.0.1:") || !browserBinary.startsWith("/") ||
    capability.length < 32 || password.length < 15) {
  throw new Error("managed-user browser configuration is invalid");
}

const browser = await playwright.chromium.launch({ headless: true, executablePath: browserBinary });
async function submit(page, path, fields) {
  const form = await page.goto(`${origin}${path}`, { waitUntil: "domcontentloaded", timeout: 10_000 });
  if (form?.status() !== 200) throw new Error(`managed-user form unavailable (${form?.status() ?? 0} ${form?.url() ?? ""})`);
  for (const [name, value] of Object.entries(fields)) await page.locator(`input[name=${name}]`).fill(value);
  const pending = page.waitForResponse((response) => response.url().endsWith(path) &&
    response.request().method() === "POST", { timeout: 10_000 });
  await page.locator("button[type=submit]").click();
  const status = (await pending).status();
  if (status === 303) await page.waitForURL(`${origin}/app`, { waitUntil: "domcontentloaded", timeout: 10_000 });
  return status;
}

try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const activation = await submit(page, "/auth/local-managed/activate", {
    invitation_id: "invite-001", activation_token: capability,
    new_password: password, confirm_password: password,
  });
  const activatedSession = (await context.request.get(`${origin}/auth/session`)).status();
  const csrf = (await context.cookies(origin)).find((cookie) =>
    cookie.name === "__Host-pqcscan-user-csrf")?.value ?? "";
  const logout = (await context.request.post(`${origin}/auth/logout`, {
    headers: { "Origin": origin, "Sec-Fetch-Site": "same-origin", "X-PQCScan-CSRF": csrf },
  })).status();
  const loggedOutSession = (await context.request.get(`${origin}/auth/session`)).status();
  const login = await submit(page, "/auth/local-managed/login", {
    username: "ordinary.user", password,
  });
  const loginSession = (await context.request.get(`${origin}/auth/session`)).status();
  const publicDenied = await page.goto(`${origin}/admin/local-managed/recovery/begin`, { timeout: 10_000 });
  const result = { activation, activatedSession, logout, loggedOutSession, login, loginSession,
    publicDenied: publicDenied?.status() ?? 0 };
  process.stdout.write(JSON.stringify(result));
  if (activation !== 303 || activatedSession !== 200 || logout !== 204 || loggedOutSession !== 401 ||
      login !== 303 || loginSession !== 200 || publicDenied?.status() !== 404) process.exitCode = 1;
} finally {
  await browser.close();
}
