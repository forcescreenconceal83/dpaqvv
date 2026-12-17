// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { expect, test } from "@playwright/test";

test("a new workspace reaches its first real scan report in under five minutes", async ({ page }) => {
  test.setTimeout(300_000);
  // Keep this independent of any earlier scans. The POST and report use the real backend.
  await page.route("**/api/scans", (route) =>
    route.request().method() === "GET" ? route.fulfill({ json: [] }) : route.continue(),
  );
  await page.goto("/app");
  await page.getByLabel("GitHub repository", { exact: true }).fill("github.com/octocat/Hello-World");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Review and start your scan" })).toBeVisible();
  await page.getByRole("button", { name: "Start scan", exact: true }).click();
  await expect(page).toHaveURL(/\/scan\/[\w-]+/, { timeout: 30_000 });
  await expect(page.getByRole("tab", { name: "Readiness report" }))
    .toHaveAttribute("aria-selected", "true", { timeout: 240_000 });
  await expect(page.getByText("This scan failed")).toHaveCount(0);
});
