import { defineConfig } from "@playwright/test";

const PORT = 8799;

export default defineConfig({
  testDir: "e2e",
  workers: 1,
  use: { baseURL: `http://localhost:${PORT}`, browserName: "chromium" },
  webServer: {
    // A fresh state directory every run: the spec starts from "no passkey registered".
    command: `rm -rf .wrangler/e2e-state && npx wrangler dev --port ${PORT} --persist-to .wrangler/e2e-state --var SETUP_CODE:e2e-setup-code-long`,
    url: `http://localhost:${PORT}/relay-info`,
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
