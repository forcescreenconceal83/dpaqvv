// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { defineConfig, devices } from "@playwright/test";

/*
 * End-to-end tests against the real backend and the real production build of the web app.
 *
 *   npm run e2e            builds the web app, starts both servers, runs every test
 *
 * Ports 3010 (web) and 8010 (API) are used so a normal dev setup on 3000/8000 can keep running.
 * The backend gets a fresh SQLite database each run, dev mode off (real sign-in) and no LLM keys.
 * Scans clone https://github.com/octocat/Hello-World, so the scan test needs internet access.
 */

const WEB_PORT = 3010;
const API_PORT = 8010;
export const BASE_URL = `http://127.0.0.1:${WEB_PORT}`;

const backendDir = path.resolve(__dirname, "../backend");
const venvPython = path.join(backendDir, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
const python = process.env.QP_E2E_PYTHON || (existsSync(venvPython) ? venvPython : "python");
const database = path.join(os.tmpdir(), "quantumpatch-e2e.db");
const removeDatabase = `"${python}" -c "import os,sys; [os.remove(p) for p in sys.argv[1:] if os.path.exists(p)]" "${database}" "${database}-wal" "${database}-shm"`;

export default defineConfig({
  testDir: "./e2e",
  // One shared instance and database: tests run one at a time, in a fixed order.
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: BASE_URL,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [
    // Creates the first admin through the real /setup page and saves that browser session.
    { name: "setup", testMatch: /.*\.setup\.ts/, use: { ...devices["Desktop Chrome"] } },
    {
      name: "app",
      dependencies: ["setup"],
      use: { ...devices["Desktop Chrome"], storageState: "e2e/.auth/admin.json" },
    },
  ],
  webServer: [
    {
      name: "api",
      command: `${removeDatabase} && "${python}" -m uvicorn app.main:app --host 127.0.0.1 --port ${API_PORT}`,
      cwd: backendDir,
      url: `http://127.0.0.1:${API_PORT}/health`,
      reuseExistingServer: false,
      timeout: 60_000,
      env: {
        DATABASE_URL: `sqlite+aiosqlite:///${database}`,
        DB_PATH: database,
        QP_DEV_MODE: "false",
        QP_SECRET_KEY: "e2e-only-secret-key-0123456789abcdef0123456789",
        QP_PUBLIC_URL: BASE_URL,
        QP_COOKIE_SECURE: "false",
        QP_SIGNUP_MODE: "invite_only",
        // Test-only master key for stored AI provider keys (32 bytes, base64)
        QP_MASTER_KEY: "ZTJlLW9ubHktbWFzdGVyLWtleS0wMTIzNDU2Nzg5YWI=",
        // Offline: deterministic scans with no LLM calls
        LLM_API_KEYS: " ",
        LLM_API_KEY: " ",
        LLM_FALLBACK_API_KEYS: " ",
        LLM_FALLBACK_API_KEY: " ",
        CLONE_ROOT: path.join(os.tmpdir(), "quantumpatch-e2e-repos"),
      },
    },
    {
      name: "web",
      // The /api rewrite is fixed at build time, so the build must point at the test API.
      command: "npm run build && node scripts/standalone.mjs",
      url: BASE_URL,
      reuseExistingServer: false,
      timeout: 300_000,
      env: {
        QP_BACKEND_URL: `http://127.0.0.1:${API_PORT}`,
        PORT: String(WEB_PORT),
        HOSTNAME: "127.0.0.1",
      },
    },
  ],
});
