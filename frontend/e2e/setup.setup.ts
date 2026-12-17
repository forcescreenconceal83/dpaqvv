// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { expect, test as setup } from "@playwright/test";
import { ADMIN } from "./helpers";

setup("first run: the setup page creates the administrator", async ({ page }) => {
  // A fresh instance sends visitors of the app to first-run setup.
  await page.goto("/app");
  await expect(page).toHaveURL(/\/setup/);
  await expect(page.getByRole("heading", { name: "Set up QuantumPatch" })).toBeVisible();

  await page.getByLabel("Name").fill(ADMIN.name);
  await page.getByLabel("Organization").fill(ADMIN.org);
  await page.getByLabel("Email address").fill(ADMIN.email);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN.password);
  await page.getByRole("button", { name: "Create administrator account" }).click();

  await expect(page).toHaveURL(/\/app/);
  const session = await (await page.request.get("/api/auth/me")).json();
  expect(session.user.email).toBe(ADMIN.email);
  expect(session.active_org).toMatchObject({ name: ADMIN.org, role: "owner" });

  // The other tests start signed in as this admin.
  await page.context().storageState({ path: "e2e/.auth/admin.json" });
});
