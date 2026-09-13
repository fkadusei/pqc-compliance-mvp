import { defineConfig } from "@playwright/test";

const executablePath = process.env["PQC_BROWSER_EXECUTABLE"];
export default defineConfig({
  testDir: "./apps/provider-admin/e2e", testMatch: "preview.spec.ts", outputDir: process.env["PQC_PLAYWRIGHT_OUTPUT_DIR"] ?? "./test-results/provider-admin", workers: 1, retries: 0, forbidOnly: true, reporter: "list",
  use: { baseURL: "http://127.0.0.1:5177", headless: true, viewport: { width: 1440, height: 1100 }, serviceWorkers: "block", acceptDownloads: false, launchOptions: executablePath === undefined ? {} : { executablePath } },
  webServer: { command: "VITE_PQCSCAN_PROVIDER_MODE=fixtures npm exec --workspace=@pqcscan/provider-admin -- vite --host 127.0.0.1 --port 5177 --strictPort", url: "http://127.0.0.1:5177", reuseExistingServer: false, timeout: 30_000 },
});
