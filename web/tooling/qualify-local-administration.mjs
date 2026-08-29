import fs from "node:fs";
import path from "node:path";
import playwright from "playwright-core";

const origin = process.env.PQC_LOCAL_ADMIN_ORIGIN ?? "";
const actorPasswordFile = process.env.PQC_LOCAL_ADMIN_ACTOR_PASSWORD_FILE ?? "";
const peerPasswordFile = process.env.PQC_LOCAL_ADMIN_PEER_PASSWORD_FILE ?? "";
const activationCaptureFile = process.env.PQC_LOCAL_ADMIN_ACTIVATION_CAPTURE_FILE ?? "";
const browserBinary = process.env.PQC_LOCAL_ADMIN_BROWSER_BINARY ?? "";
if (!/^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin) || !path.isAbsolute(browserBinary) || !path.isAbsolute(activationCaptureFile)) throw new Error("local administration browser configuration is invalid");

function readPrivate(name) {
  if (!path.isAbsolute(name)) throw new Error("credential path is invalid");
  const info = fs.lstatSync(name);
  if (!info.isFile() || info.isSymbolicLink() || info.size < 15 || info.size > 1024 || (info.mode & 0o077) !== 0) throw new Error("credential file is invalid");
  return fs.readFileSync(name);
}

const actorBuffer = readPrivate(actorPasswordFile);
const peerBuffer = readPrivate(peerPasswordFile);
const actorPassword = actorBuffer.toString("utf8");
const peerPassword = peerBuffer.toString("utf8");
const browser = await playwright.chromium.launch({ headless: true, executablePath: browserBinary });
const events = [];

async function captureSubmit(page, pathname, fields) {
  let resolveMetadata;
  const metadataPromise = new Promise((resolve) => { resolveMetadata = resolve; });
  const listener = async (request) => {
    if (request.method() !== "POST" || request.url() !== `${origin}${pathname}`) return;
    const headers = await request.allHeaders();
    resolveMetadata({
      pathname,
      origin: headers.origin ?? "<missing>",
      secFetchSite: headers["sec-fetch-site"] ?? "<missing>",
      formCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-local-form="),
      sessionCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-session="),
      csrfCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-csrf="),
      fields: [...new URLSearchParams(request.postData() ?? "").keys()].sort(),
    });
  };
  page.on("request", listener);
  const responsePromise = page.waitForResponse((response) => response.url() === `${origin}${pathname}` && response.request().method() === "POST", { timeout: 10_000 });
  for (const [name, value] of Object.entries(fields)) await page.locator(`input[name=${name}]`).fill(value);
  await page.locator("button[type=submit]").click();
  const response = await responsePromise;
  const metadata = await Promise.race([metadataPromise, new Promise((resolve) => setTimeout(() => resolve({ capture: "timeout" }), 1_000))]);
  page.off("request", listener);
  events.push({ status: response.status(), ...metadata });
  return response;
}

try {
  const actorContext = await browser.newContext({ ignoreHTTPSErrors: true });
  const actorPage = await actorContext.newPage();
  await actorPage.goto(`${origin}/auth/login`, { waitUntil: "domcontentloaded" });
  await captureSubmit(actorPage, "/auth/login", { username: "admin.one", password: actorPassword });
  await actorPage.waitForURL(`${origin}/`, { timeout: 10_000 });
  let response = await actorPage.goto(`${origin}/admin/local/administrators`, { waitUntil: "domcontentloaded" });
  if (response?.status() !== 200) throw new Error("administrator list unavailable");
  response = await actorPage.goto(`${origin}/admin/local/administrators/add`, { waitUntil: "domcontentloaded" });
  if (response?.status() !== 200) throw new Error("administrator add form unavailable");
  await captureSubmit(actorPage, "/admin/local/administrators/add", {
    account_id: "browser-admin-002", username: "admin.browser", subject: "admin-browser", current_password: actorPassword,
  });
  const activation = await actorPage.locator("input[name=activation_credential]").inputValue();
  if (!/^[A-Za-z0-9_-]{43}$/.test(activation)) throw new Error("activation handoff is invalid");
  fs.writeFileSync(activationCaptureFile, activation, { encoding: "utf8", mode: 0o600, flag: "wx" });

  const peerContext = await browser.newContext({ ignoreHTTPSErrors: true });
  const peerPage = await peerContext.newPage();
  await peerPage.goto(`${origin}/auth/local/activate`, { waitUntil: "domcontentloaded" });
  await captureSubmit(peerPage, "/auth/local/activate", { username: "admin.browser", activation_token: activation, password: peerPassword });
  await peerPage.waitForURL(`${origin}/`, { timeout: 10_000 });
  await peerContext.close();

  await actorPage.goto(`${origin}/admin/local/administrators/disable?account_id=browser-admin-002`, { waitUntil: "domcontentloaded" });
  await captureSubmit(actorPage, "/admin/local/administrators/disable", { confirmation: "DISABLE", current_password: actorPassword });
  await actorPage.waitForURL(`${origin}/admin/local/administrators`, { timeout: 10_000 });
  await actorPage.goto(`${origin}/admin/local/administrators/remove?account_id=browser-admin-002`, { waitUntil: "domcontentloaded" });
  await captureSubmit(actorPage, "/admin/local/administrators/remove", { confirmation: "REMOVE", current_password: actorPassword });
  await actorPage.waitForURL(`${origin}/admin/local/administrators`, { timeout: 10_000 });
  response = await actorPage.goto(`${origin}/admin/local/administrators`, { waitUntil: "domcontentloaded" });
  const removedVisible = response?.status() === 200 && (await actorPage.locator("body").innerText()).includes("REMOVED");
  process.stdout.write(JSON.stringify({ events, removedVisible }));
  if (!removedVisible || events.length !== 5 || events.some((event) => ![200, 303].includes(event.status) || event.origin !== origin ||
      event.secFetchSite !== "same-origin" || !event.formCookiePresent)) process.exitCode = 1;
} finally {
  actorBuffer.fill(0);
  peerBuffer.fill(0);
  await browser.close();
}
