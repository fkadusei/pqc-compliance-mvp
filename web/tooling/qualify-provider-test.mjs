import playwright from "playwright-core";
import { readFileSync } from "node:fs";
const input = JSON.parse(readFileSync(0, "utf8"));
if (!input.origin.startsWith("https://127.0.0.1:") || !input.browser.startsWith("/")) throw Error("Invalid local browser configuration");
const browser = await playwright.chromium.launch({ headless: true, executablePath: input.browser });
try {
 const context = await browser.newContext({ ignoreHTTPSErrors: true });
 await context.addCookies([
  { name: "__Host-pqcscan-session", value: input.session, url: input.origin, secure: true, httpOnly: true, sameSite: "Strict" },
  { name: "__Host-pqcscan-csrf", value: input.csrf, url: input.origin, secure: true, httpOnly: false, sameSite: "Strict" },
 ]);
 const page = await context.newPage();
 const failures = []; page.on("pageerror", () => failures.push("page-error"));
 await page.goto(input.origin.replace("127.0.0.1", "localhost") + "/", { waitUntil: "domcontentloaded" });
 await page.goto(input.origin + "/admin/provider-test/callback?" + new URLSearchParams({ state: input.state, code: "callback-code-canary" }), { waitUntil: "domcontentloaded" });
 await page.getByText("Provider test passed. The provider remains inactive.").waitFor({ timeout: 15000 });
 if (new URL(page.url()).search !== "" || failures.length !== 0) throw Error("Callback did not clear URL or failed script execution");
 if (await page.locator("body").innerText().then(text => text.includes(input.state) || text.includes("callback-code-canary"))) throw Error("Callback material rendered");
 await context.close();
 process.stdout.write("Private callback browser passed\n");
} finally { await browser.close(); }
