import fs from "node:fs";
import path from "node:path";
import playwright from "playwright-core";

const origin = process.env.PQC_LOCAL_AUTH_ORIGIN ?? "";
const mode = process.env.PQC_LOCAL_AUTH_MODE ?? "";
const username = process.env.PQC_LOCAL_AUTH_USERNAME ?? "";
const currentPasswordFile = process.env.PQC_LOCAL_AUTH_CURRENT_PASSWORD_FILE ?? "";
const newPasswordFile = process.env.PQC_LOCAL_AUTH_NEW_PASSWORD_FILE ?? "";
const recoveryFile = process.env.PQC_LOCAL_AUTH_RECOVERY_FILE ?? "";
const browserBinary = process.env.PQC_LOCAL_AUTH_BROWSER_BINARY ?? "";

if (!/^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin) ||
    !["password-change", "recovery"].includes(mode) ||
    !/^[A-Za-z0-9][A-Za-z0-9._@-]{2,63}$/.test(username) || !path.isAbsolute(browserBinary)) {
  throw new Error("local lifecycle browser qualification configuration is invalid");
}

function readPrivate(pathname, minimum, maximum) {
  if (!path.isAbsolute(pathname)) throw new Error("local lifecycle credential path is invalid");
  const info = fs.lstatSync(pathname);
  if (!info.isFile() || info.isSymbolicLink() || info.size < minimum || info.size > maximum || (info.mode & 0o077) !== 0) {
    throw new Error("local lifecycle credential file is invalid");
  }
  return fs.readFileSync(pathname);
}

const currentBuffer = mode === "password-change" ? readPrivate(currentPasswordFile, 15, 1024) : Buffer.alloc(0);
const newBuffer = readPrivate(newPasswordFile, 15, 1024);
const recoveryBuffer = mode === "recovery" ? readPrivate(recoveryFile, 32, 128) : Buffer.alloc(0);
const currentPassword = currentBuffer.toString("utf8");
const newPassword = newBuffer.toString("utf8");
const recovery = recoveryBuffer.toString("utf8").trim();
const { chromium } = playwright;
const browser = await chromium.launch({ headless: true, executablePath: browserBinary });

async function submitAndCapture(page, pathname, fields) {
  let resolveMetadata;
  const metadataPromise = new Promise((resolve) => { resolveMetadata = resolve; });
  const listener = async (request) => {
    if (request.method() !== "POST" || request.url() !== `${origin}${pathname}`) return;
    const headers = await request.allHeaders();
    resolveMetadata({
      origin: headers.origin ?? "<missing>",
      secFetchSite: headers["sec-fetch-site"] ?? "<missing>",
      contentType: headers["content-type"] ?? "<missing>",
      formCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-local-form="),
      sessionCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-session="),
      csrfCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-csrf="),
      fields: [...new URLSearchParams(request.postData() ?? "").keys()].sort(),
    });
  };
  page.on("request", listener);
  const responsePromise = page.waitForResponse(
    (response) => response.url() === `${origin}${pathname}` && response.request().method() === "POST",
    { timeout: 10_000 },
  );
  for (const [name, value] of Object.entries(fields)) await page.locator(`input[name=${name}]`).fill(value);
  await page.locator("button[type=submit]").click();
  const response = await responsePromise;
  const metadata = await Promise.race([
    metadataPromise,
    new Promise((resolve) => setTimeout(() => resolve({ capture: "timeout" }), 1_000)),
  ]);
  page.off("request", listener);
  return { httpStatus: response.status(), metadata };
}

try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const results = [];
  if (mode === "password-change") {
    let response = await page.goto(`${origin}/auth/login?return_route=portfolio`, { waitUntil: "domcontentloaded", timeout: 10_000 });
    if (response?.status() !== 200 || response.headers()["referrer-policy"] !== "same-origin") throw new Error("login form policy is invalid");
    results.push(await submitAndCapture(page, "/auth/login", { username, password: currentPassword }));
    response = await page.goto(`${origin}/auth/local/password?return_route=portfolio`, { waitUntil: "domcontentloaded", timeout: 10_000 });
    if (response?.status() !== 200 || response.headers()["referrer-policy"] !== "same-origin") throw new Error("password-change form policy is invalid");
    results.push(await submitAndCapture(page, "/auth/local/password", {
      current_password: currentPassword,
      new_password: newPassword,
      confirm_password: newPassword,
    }));
  } else {
    const response = await page.goto(`${origin}/auth/local/recover?return_route=portfolio`, { waitUntil: "domcontentloaded", timeout: 10_000 });
    if (response?.status() !== 200 || response.headers()["referrer-policy"] !== "same-origin") throw new Error("recovery form policy is invalid");
    results.push(await submitAndCapture(page, "/auth/local/recover", {
      username,
      recovery_token: recovery,
      new_password: newPassword,
      confirm_password: newPassword,
    }));
  }
  const sessionResponse = await page.goto(`${origin}/auth/session`, { waitUntil: "domcontentloaded", timeout: 10_000 });
  const result = { mode, results, sessionStatus: sessionResponse?.status() ?? 0 };
  process.stdout.write(JSON.stringify(result));
  if (sessionResponse?.status() !== 200 || results.some((entry) => entry.httpStatus !== 303 || entry.metadata.origin !== origin ||
      entry.metadata.secFetchSite !== "same-origin" || entry.metadata.contentType !== "application/x-www-form-urlencoded" ||
      entry.metadata.formCookiePresent !== true)) process.exitCode = 1;
} finally {
  currentBuffer.fill(0);
  newBuffer.fill(0);
  recoveryBuffer.fill(0);
  await browser.close();
}
