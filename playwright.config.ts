import { defineConfig } from "@playwright/test";

// Runs against a production build, as the "Proven, not claimed" rule asks.
export default defineConfig({
  testDir: "tests/e2e",
  // One at a time: the tests share one database, one worker process and one Docker engine.
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://localhost:4310" },
  webServer: {
    command: "npm run build && npm run start",
    url: "http://localhost:4310/api/health",
    reuseExistingServer: true,
    timeout: 240_000,
  },
});
