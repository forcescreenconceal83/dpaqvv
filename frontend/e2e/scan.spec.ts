import { expect, test } from "@playwright/test";

test("a signed-in user scans a repository and watches it finish live", async ({ page }) => {
  test.setTimeout(180_000); // clones a (tiny) repository from GitHub

  await page.goto("/");
  await page.locator("#repo-url").fill("https://github.com/octocat/Hello-World");
  await page.getByRole("button", { name: "Scan repo", exact: true }).click();

  await expect(page).toHaveURL(/\/scan\/[\w-]+/, { timeout: 30_000 });
  // While it runs, the live agent trace is shown; when it finishes, the report opens.
  await expect(page.getByRole("tab", { name: "Agent trace" })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Readiness report" }))
    .toHaveAttribute("aria-selected", "true", { timeout: 150_000 });
  await expect(page.getByText("This scan failed")).toHaveCount(0);

  const scanId = page.url().split("/scan/")[1];
  const scan = await (await page.request.get(`/api/scans/${scanId}`)).json();
  expect(scan.status).toBe("done");
});
