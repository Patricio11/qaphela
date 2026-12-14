import { defineConfig } from "@playwright/test";

// Runs against a production build, as the "Proven, not claimed" rule asks.
export default defineConfig({
  testDir: "tests/e2e",
  reporter: [["list"]],
  use: { baseURL: "http://localhost:4310" },
  webServer: {
    command: "npm run build && npm run start",
    url: "http://localhost:4310/api/health",
    reuseExistingServer: true,
    timeout: 240_000,
  },
});
