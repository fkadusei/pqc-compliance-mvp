import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./apps/provider-admin/e2e",
  testMatch: "supported.spec.ts",
  outputDir: process.env["PQC_PLAYWRIGHT_OUTPUT_DIR"] ?? "./test-results/provider-admin-supported",
  workers: 1,
  retries: 0,
  timeout: 45_000,
  forbidOnly: true,
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:5178",
    headless: true,
    viewport: { width: 1440, height: 1100 },
    serviceWorkers: "block",
    acceptDownloads: false,
  },
  webServer: {
    command: "VITE_PQCSCAN_PROVIDER_MODE=fixtures npm exec --workspace=@pqcscan/provider-admin -- vite --host 127.0.0.1 --port 5178 --strictPort",
    url: "http://127.0.0.1:5178",
    reuseExistingServer: false,
    timeout: 30_000,
  },
  projects: [
    { name: "chromium-supported", use: { ...devices["Desktop Chrome"], browserName: "chromium" } },
    { name: "firefox-supported", use: { ...devices["Desktop Firefox"], browserName: "firefox" } },
    { name: "webkit-supported", use: { ...devices["Desktop Safari"], browserName: "webkit" } },
  ],
});
