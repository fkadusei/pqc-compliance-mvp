import { defineConfig } from "@playwright/test";

export const fixtureBaseURL = "http://127.0.0.1:5174";
export const sameOriginBaseURL = "http://127.0.0.1:5175";
const outputRoot = process.env["PQC_PLAYWRIGHT_OUTPUT_DIR"] ?? "./test-results";

export default defineConfig({
  testDir: "./e2e",
  testMatch: "**/*.spec.ts",
  outputDir: `${outputRoot}/browser-artifacts`,
  snapshotPathTemplate: "{testDir}/__screenshots__/{projectName}/{arg}{ext}",
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  workers: 1,
  timeout: 30_000,
  reporter: [
    ["list"],
    ["html", { outputFolder: `${outputRoot}/browser-report`, open: "never" }],
  ],
  expect: {
    timeout: 5_000,
    toHaveScreenshot: {
      animations: "disabled",
      caret: "hide",
      maxDiffPixels: 0,
    },
  },
  use: {
    baseURL: sameOriginBaseURL,
    browserName: "chromium",
    headless: true,
    viewport: { width: 1440, height: 1200 },
    contextOptions: {
      locale: "en-US",
      timezoneId: "UTC",
      colorScheme: "dark",
      reducedMotion: "reduce",
      serviceWorkers: "block",
      acceptDownloads: false,
      ignoreHTTPSErrors: false,
    },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    video: "off",
  },
  projects: [{ name: "chromium-pinned" }],
  webServer: [
    {
      name: "fixture-dashboard",
      command: "npm run dev --workspace=@pqcscan/dashboard",
      url: fixtureBaseURL,
      reuseExistingServer: false,
      timeout: 30_000,
      stdout: "ignore",
      stderr: "pipe",
    },
    {
      name: "same-origin-dashboard",
      command: "npm run dev:same-origin --workspace=@pqcscan/dashboard",
      url: sameOriginBaseURL,
      reuseExistingServer: false,
      timeout: 30_000,
      stdout: "ignore",
      stderr: "pipe",
    },
  ],
});
