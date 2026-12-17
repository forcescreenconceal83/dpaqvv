// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { expect, test } from "@playwright/test";

const KEY = "sk-e2e-0123456789abcdefQRST";

test("an organization adds its own AI provider; the key is never shown again", async ({ page }) => {
  await page.goto("/settings/ai-providers");
  await expect(page.getByTestId("ai-in-use")).toContainText("without AI");

  await page.getByRole("button", { name: "Add a provider" }).click();
  await page.getByRole("combobox", { name: "Provider" }).selectOption("custom");
  await page.getByLabel("Name").fill("Team gateway");
  await page.getByLabel("Base URL").fill("https://8.8.8.8/v1");      // public address, no DNS lookup
  await page.getByLabel("API key").fill(KEY);
  await page.getByLabel(/Fast model/).fill("fast-model-1");
  await page.getByRole("button", { name: "Add provider" }).click();

  await expect(page.getByText("Team gateway")).toBeVisible();
  await expect(page.getByText("••••QRST")).toBeVisible();
  await expect(page.getByTestId("ai-in-use")).toContainText("your provider (fast-model-1)");
  await page.reload();
  await expect(page.getByText("••••QRST")).toBeVisible();
  expect(await page.content()).not.toContain(KEY);

  // An address inside the network is refused with a reason.
  await page.getByRole("button", { name: "Edit" }).click();
  await page.getByLabel("Base URL").fill("https://169.254.169.254/v1");
  await page.getByRole("button", { name: "Save provider" }).click();
  await expect(page.getByText(/is a private or reserved address/)).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();

  await page.getByLabel("US dollars per month").fill("12.5");
  await page.getByRole("button", { name: "Save budget" }).click();
  await expect(page.getByText("of $12.50 spent this month")).toBeVisible();

  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("No provider yet.")).toBeVisible();
});
