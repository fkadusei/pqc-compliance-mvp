import fs from "node:fs";
import path from "node:path";
import playwright from "playwright-core";

const origin = process.env.PQC_LOCAL_AUTH_ORIGIN ?? "";
const passwordFile = process.env.PQC_LOCAL_AUTH_PASSWORD_FILE ?? "";
const browserBinary = process.env.PQC_LOCAL_AUTH_BROWSER_BINARY ?? "";

if (!/^https:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(origin) ||
    !path.isAbsolute(passwordFile) || !path.isAbsolute(browserBinary)) {
  throw new Error("local browser qualification configuration is invalid");
}

const passwordInfo = fs.lstatSync(passwordFile);
if (!passwordInfo.isFile() || passwordInfo.isSymbolicLink() || passwordInfo.size < 15 || passwordInfo.size > 1024) {
  throw new Error("local browser qualification password fixture is invalid");
}

const passwordBuffer = fs.readFileSync(passwordFile);
const password = passwordBuffer.toString("utf8");
const { chromium } = playwright;
const browser = await chromium.launch({ headless: true, executablePath: browserBinary });

try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  let resolveMetadata;
  const metadataPromise = new Promise((resolve) => { resolveMetadata = resolve; });

  page.on("request", async (request) => {
    if (request.method() !== "POST" || request.url() !== `${origin}/auth/login`) return;
    const headers = await request.allHeaders();
    resolveMetadata({
      origin: headers.origin ?? "<missing>",
      secFetchSite: headers["sec-fetch-site"] ?? "<missing>",
      contentType: headers["content-type"] ?? "<missing>",
      formCookiePresent: (headers.cookie ?? "").includes("__Host-pqcscan-local-form="),
      fields: [...new URLSearchParams(request.postData() ?? "").keys()].sort(),
    });
  });

  const formResponse = await page.goto(`${origin}/auth/login?return_route=portfolio`, {
    waitUntil: "domcontentloaded",
    timeout: 10_000,
  });
  if (formResponse?.status() !== 200 || formResponse.headers()["referrer-policy"] !== "same-origin") {
    throw new Error("local browser qualification form policy is invalid");
  }

  await page.locator("input[name=username]").fill("admin.one");
  await page.locator("input[name=password]").fill(password);
  const responsePromise = page.waitForResponse(
    (response) => response.url() === `${origin}/auth/login` && response.request().method() === "POST",
    { timeout: 10_000 },
  );
  await page.locator("button[type=submit]").click();
  const response = await responsePromise;
  const metadata = await Promise.race([
    metadataPromise,
    new Promise((resolve) => setTimeout(() => resolve({ capture: "timeout" }), 1_000)),
  ]);
  const result = { httpStatus: response.status(), metadata };
  process.stdout.write(JSON.stringify(result));
  const expectedFields = ["form_token", "password", "username"];
  if (result.httpStatus !== 303 || metadata.origin !== origin || metadata.secFetchSite !== "same-origin" ||
      metadata.contentType !== "application/x-www-form-urlencoded" || metadata.formCookiePresent !== true ||
      JSON.stringify(metadata.fields) !== JSON.stringify(expectedFields)) {
    process.exitCode = 1;
  }
} finally {
  passwordBuffer.fill(0);
  await browser.close();
}
