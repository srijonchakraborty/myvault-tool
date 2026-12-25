import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./test/e2e",
  timeout: 60_000,
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    channel: process.env.PW_CHANNEL || "chrome",
    headless: true,
    acceptDownloads: true,
  },
});
