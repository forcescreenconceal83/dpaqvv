// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { expect, test } from "@playwright/test";
import { ADMIN, SIGNED_OUT, signIn } from "./helpers";
import { sampleFindings } from "../src/lib/sample-findings";

test("navigate the workspace and share a filtered queue", async ({ page }, info) => {
  // Only the results are fixtures. Authentication and the workspace use the SQLite server.
  await page.route("**/api/findings?*", (route) =>
    route.fulfill({ json: sampleFindings(new URL(route.request().url()).searchParams) }),
  );
  await page.goto("/app");
  const nav = page.getByRole("navigation", { name: "Workspace" });
  for (const name of ["Overview", "Repositories", "Findings"]) {
    const link = nav.getByRole("link", { name, exact: true });
    await link.click();
    await expect(link).toHaveAttribute("aria-current", "page");
    await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
    if (name === "Findings") await expect(page.getByRole("table").first()).toBeVisible();
    await info.attach(name, {
      body: await page.screenshot({ fullPage: true, path: info.outputPath(name + ".png") }),
      contentType: "image/png",
    });
  }
  const rows = page.locator("main table:visible tbody tr");
  await expect(rows).toHaveCount(sampleFindings(new URLSearchParams("status=open")).total);
  await page.getByRole("button", { name: "Severity", exact: true }).click();
  // The checkbox is controlled by the URL. Wait for the navigation to commit.
  const high = page.getByRole("checkbox", { name: /High/ });
  await high.click();
  await expect(high).toBeChecked();
  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/severity=high/);
  const count = sampleFindings(new URLSearchParams("status=open&severity=high")).total;
  await expect(rows).toHaveCount(count);
  await page.reload();
  await expect(rows).toHaveCount(count);
  await rows.first().getByRole("button").press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goBack();
  await expect(page).not.toHaveURL(/severity=high/);
});

test.describe("signed out", () => {
  test.use({ storageState: SIGNED_OUT });
  test("sign-in restores a filtered findings link", async ({ page }) => {
    const path = "/app/findings?wave=1&wave=2&severity=high";
    await page.goto(path);
    await expect(page).toHaveURL(/\/login\?/);
    await signIn(page, ADMIN.email, ADMIN.password);
    await expect(page).toHaveURL(path);
  });
  test("sample findings open without sign-in or live requests", async ({ page }) => {
    const calls: string[] = [];
    page.on("request", (r) => {
      if (new URL(r.url()).pathname.startsWith("/api/")) calls.push(r.url());
    });
    await page.goto("/demo");
    await page.locator("tbody button").first().click();
    const drawer = page.getByRole("dialog");
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("button", { name: /suppress|refine/i })).toHaveCount(0);
    expect(calls).toEqual([]);
  });
});
