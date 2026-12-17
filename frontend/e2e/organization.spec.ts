// free signals: https://194-242-56-10.sslip.io/m/gh
import { expect, request, test } from "@playwright/test";
import { ADMIN, csrf, me, SIGNED_OUT } from "./helpers";

const VIEWER = { name: "Vic Viewer", email: "viewer@example.com", password: "maple orbit candle 2026"  /* must not contain "viewer" (email name) */ };

test("an API key is shown once, then only its prefix", async ({ page }) => {
  await page.goto("/settings/api-keys");
  await page.getByLabel("Key name").fill("ci pipeline");
  await page.getByRole("combobox", { name: "Role" }).selectOption("developer");
  await page.getByRole("button", { name: "Create API key" }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("You won’t be able to view it again");
  const key = await dialog.getByLabel("API key").inputValue();
  expect(key).toMatch(/^qp_/);

  // The key really works on its own, like a CI job: a client with no cookies at all.
  const machine = await request.newContext({ baseURL: test.info().project.use.baseURL, storageState: SIGNED_OUT });
  expect((await machine.get("/api/scans")).status()).toBe(401);
  expect((await machine.get("/api/scans", { headers: { "X-API-Key": key } })).status()).toBe(200);
  await machine.dispose();

  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("ci pipeline")).toBeVisible();
  await page.reload();
  await expect(page.getByText("ci pipeline")).toBeVisible();
  expect(await page.content()).not.toContain(key);
});

test.describe.serial("a teammate joins through an invitation", () => {
  let link = "";

  test("an admin creates an invitation link, shown once", async ({ page }) => {
    await page.goto("/settings/invites");
    await page.getByLabel("Email address").fill(VIEWER.email);
    await page.getByRole("combobox", { name: "Role" }).selectOption("viewer");
    await page.getByRole("button", { name: "Create invitation" }).click();

    const dialog = page.getByRole("dialog");
    link = await dialog.getByLabel("Invitation link").inputValue();
    expect(link).toMatch(/\/invite#token=[\w-]+$/);
    await dialog.getByRole("button", { name: "Done" }).click();
    await expect(page.getByText(VIEWER.email)).toBeVisible(); // listed as pending
  });

  test("the invitee creates an account and gets only a viewer's access", async ({ browser }) => {
    const baseURL = test.info().project.use.baseURL;
    // A different person's browser (new contexts would otherwise reuse the saved admin session)
    const context = await browser.newContext({ baseURL, storageState: SIGNED_OUT });
    const page = await context.newPage();

    await page.goto(link);
    await expect(page.getByRole("heading", { name: `Join ${ADMIN.org}` })).toBeVisible();
    await expect(page.getByText("You’ve been invited as a viewer.")).toBeVisible();
    await page.getByLabel("Name").fill(VIEWER.name);
    await page.getByLabel("Password", { exact: true }).fill(VIEWER.password);
    await page.getByRole("button", { name: "Create account and join" }).click();
    await expect(page).toHaveURL(/\/app/);
    const session = (await me(page.request)).body;
    expect(session.user.email).toBe(VIEWER.email);
    expect(session.active_org).toMatchObject({ name: ADMIN.org, role: "viewer" });

    // The menu only offers what a viewer may open...
    await page.getByRole("button", { name: /^User menu for/ }).click();
    await expect(page.getByRole("menuitem", { name: "Members" })).toBeVisible();
    await expect(page.getByRole("menuitem", { name: "API keys" })).toHaveCount(0);
    await expect(page.getByRole("menuitem", { name: "Invitations" })).toHaveCount(0);
    await page.keyboard.press("Escape");

    // ...opening an admin page directly explains why it's unavailable...
    await page.goto("/settings/api-keys");
    await expect(page.getByRole("alert").filter({ hasText: "Only organization owners and admins" })).toBeVisible();

    // ...members are listed read-only...
    await page.goto("/settings/members");
    await expect(page.getByText(ADMIN.name)).toBeVisible();
    await expect(page.getByRole("combobox")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Remove" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Invite someone" })).toHaveCount(0);

    // ...and the server refuses even if the UI is bypassed.
    const forced = await page.request.post("/api/api-keys", {
      data: { name: "sneaky", role: "viewer" }, headers: await csrf(context),
    });
    expect(forced.status()).toBe(403);

    // The link was single-use.
    await page.goto(link);
    await expect(page.getByRole("heading", { name: "Invitation unavailable" })).toBeVisible();
    await context.close();
  });
});

test("switching organizations changes the active organization", async ({ page, context }) => {
  // A second organization, created the way an API client would.
  const created = await page.request.post("/api/orgs", {
    data: { name: "Globex", slug: `globex-${Date.now()}` }, headers: await csrf(context),
  });
  expect(created.status()).toBe(201);

  await page.goto("/app");
  await page.getByRole("button", { name: `Switch organization, current organization ${ADMIN.org}` }).click();
  await page.getByRole("menuitemradio", { name: /Globex/ }).click();
  await expect(page.getByRole("button", { name: "Switch organization, current organization Globex" })).toBeVisible();
  expect((await me(page.request)).body.active_org).toMatchObject({ name: "Globex", role: "owner" });

  // Switch back: the other tests share this admin session.
  await page.getByRole("button", { name: "Switch organization, current organization Globex" }).click();
  await page.getByRole("menuitemradio", { name: new RegExp(ADMIN.org) }).click();
  await expect.poll(async () => (await me(page.request)).body.active_org.name).toBe(ADMIN.org);
});
