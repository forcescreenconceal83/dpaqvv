// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { expect, test, type Page } from "@playwright/test";
import { MOCK_FINDINGS, MOCK_SCAN_DETAIL } from "../src/lib/mockData";
import type { Finding } from "../src/types";

const sample = MOCK_FINDINGS.find((f) => f.tier2_class === "config")!;
const config: Finding = {
  ...sample,
  scan_id: "tier2_test",
  tier2_preconditions: sample.tier2_preconditions!.map((c) => ({
    ...c,
    status: "met",
    detail: "Verified",
    unlock: "",
  })),
  verification_json: {
    tier2_auto: true,
    change_id: "tier2a-0123456789ab",
    syntax_ok: true,
    rescan_clean: true,
    sandbox: "passed",
  },
};
const agent: Finding = {
  ...config,
  id: "agent",
  file_path: "verify.go",
  algorithm: "EdDSA",
  tier2_class: "in_repo",
  tier2_reason: "Signing and verification are in this repository.",
  tier2_preconditions: [],
  verification_json: {
    tier2_agent: true,
    protocol: "jwt:EdDSA",
    change_id: "tier2b-jwt-EdDSA",
    attempts: 2,
    sandbox_status: "passed",
    summary: "Accept <strong>both</strong> algorithms",
    changed_files: ["verify.go", "sign.go"],
    switch: { name: "NEW_SIGNING", default: "off", how_to_enable: "Enable after review." },
  },
};

async function showReport(page: Page, findings: Finding[]) {
  await page.route("**/api/scans/tier2_test", (r) =>
    r.fulfill({ json: { ...MOCK_SCAN_DETAIL, id: "tier2_test", findings } }),
  );
  await page.route("**/api/scans/tier2_test/stream*", (r) => r.fulfill({ status: 204 }));
  await page.route("**/api/scans/tier2_test/events*", (r) => r.fulfill({ json: [] }));
  await page.goto("/scan/tier2_test");
  await expect(page.getByRole("tab", { name: "Readiness report" })).toHaveAttribute("aria-selected", "true");
}

test("Tier 2a explains blocked checks and shows the proposed diff in the public demo", async ({ page }, info) => {
  await page.goto("/demo");
  await page.getByRole("button", { name: /deploy\/nginx.conf/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Tier 2a · config")).toBeVisible();
  await expect(dialog.getByText("1 of 3 met")).toBeVisible();
  await expect(dialog.getByText('openssl: "3.5"', { exact: false })).toBeVisible();
  await expect(dialog.getByText("Proposed change (not applied)")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Open Tier 2 pull request" })).toHaveCount(0);
  await dialog
    .getByRole("heading", { name: "Before this can be applied automatically" })
    .evaluate((el) => el.scrollIntoView({ block: "center" }));
  const path = info.outputPath("tier2a-drawer.png");
  await page.screenshot({ path, animations: "disabled" });
  await info.attach("Tier 2a drawer", { path, contentType: "image/png" });
});

test("verified changes group by id, open separately and share their PR link", async ({ page }) => {
  const requests: unknown[] = [];
  const prUrl = "https://github.com/example/project/pull/7";
  await page.route("**/api/scans/tier2_test/tier2-pr", async (r) => {
    expect(r.request().method()).toBe("POST");
    requests.push(r.request().postDataJSON());
    await r.fulfill({ json: { pr_url: prUrl } });
  });
  await showReport(page, [config, agent, { ...agent, id: "agent2", file_path: "sign.go" }]);
  const cards = page.getByRole("region", { name: "Verified Tier 2 changes" });
  await expect(cards.getByRole("article")).toHaveCount(2);
  const card = cards.getByRole("article", { name: "Tier 2b · in-repo" });
  await expect(card.getByText("2 findings")).toBeVisible();
  await expect(card.getByText("Accept <strong>both</strong> algorithms")).toBeVisible();
  await expect(card.getByText("NEW_SIGNING")).toBeVisible();
  await expect(card.getByText("Beta: an AI wrote this change.", { exact: false })).toBeVisible();
  await card.getByRole("button", { name: "Open Tier 2 pull request" }).click();
  await expect(card.getByRole("link", { name: "View Tier 2 pull request" })).toHaveAttribute("href", prUrl);
  await page.getByRole("row").filter({ hasText: "sign.go" }).click();
  await expect(page.getByRole("dialog").getByRole("link", { name: "View Tier 2 pull request" })).toHaveAttribute(
    "href",
    prUrl,
  );
  await page.keyboard.press("Escape");
  await cards
    .getByRole("article", { name: "Tier 2a · config" })
    .getByRole("button", { name: "Open Tier 2 pull request" })
    .click();
  await expect(cards.getByRole("link", { name: "View Tier 2 pull request" })).toHaveCount(2);
  expect(requests).toEqual([{ change: "tier2b-jwt-EdDSA" }, { change: "tier2a-0123456789ab" }]);
});

test("a changed base prompts a rescan and Tier 2 alone can enable fixes", async ({ page }) => {
  await page.route("**/api/scans/tier2_test/tier2-pr", (r) =>
    r.fulfill({ status: 409, json: { detail: "outdated", code: "BASE_CHANGED" } }),
  );
  await showReport(page, [agent, { ...config, verification_json: {} }]);
  await expect(page.getByRole("button", { name: "Auto-fix verifiable issues" })).toBeEnabled();
  await page.getByRole("button", { name: "Open Tier 2 pull request" }).click();
  await expect(page.getByText(/Rescan it and verify/)).toBeVisible();
});
