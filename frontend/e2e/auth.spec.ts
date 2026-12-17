// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { expect, test } from "@playwright/test";
import { ADMIN, formError, me, signIn, SIGNED_OUT } from "./helpers";

// These tests sign in with fresh browsers, so signing out never ends the shared admin session.
test.use({ storageState: SIGNED_OUT });

test("signed-out visitors are sent to sign in, then back to where they were going", async ({ page }) => {
  await page.goto("/settings/members");
  await expect(page).toHaveURL(/\/login\?next=%2Fsettings%2Fmembers/);

  await signIn(page, ADMIN.email, "not the right password");
  await expect(formError(page)).toHaveText(/Incorrect email or password/);

  await signIn(page, ADMIN.email, ADMIN.password);
  await expect(page).toHaveURL(/\/settings\/members/);
  await expect(page.getByRole("heading", { name: "Members" })).toBeVisible();
  await expect(page.getByText(`${ADMIN.name} (you)`)).toBeVisible();
});

test("signing out ends the session on the server", async ({ page }) => {
  await page.goto("/login");
  await signIn(page, ADMIN.email, ADMIN.password);
  await expect(page).toHaveURL(/\/app/);
  expect((await me(page.request)).status).toBe(200);

  await page.getByRole("button", { name: /^User menu for/ }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();

  await expect.poll(async () => (await me(page.request)).status).toBe(401);
  await page.goto("/app");
  await expect(page).toHaveURL(/\/login/);
});
