// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { expect, test, type Page } from "@playwright/test";
import type { FixesPage, FixItem } from "../src/lib/fixes";
import { ADMIN, SIGNED_OUT, signIn } from "./helpers";

const gateway = {
  scan_id: "scan_gateway",
  repo_key: "gateway",
  repo_name: "acme/gateway",
  repo_url: "https://github.com/acme/gateway",
  scanned_at: "2026-12-22T10:00:00Z",
};
const edge = { ...gateway, scan_id: "scan_edge", repo_key: "edge", repo_name: "acme/edge", repo_url: "https://github.com/acme/edge" };
const agent: FixItem = {
  ...gateway,
  kind: "tier2b",
  status: "ready",
  change_id: "tier2b-jwt-EdDSA",
  title: "Accept ML-DSA alongside jwt:EdDSA",
  pr_url: "",
  files: ["pkg/web/auth.go", "pkg/jwk/mldsa.go"],
  finding_ids: ["f1", "f2"],
  detail: "",
  summary: "Accepts <strong>both</strong> algorithms",
  switch: { name: "JWT_MLDSA_ENABLED", default: "off" },
  sandbox: "6 of 7 checks passed",
};
const config: FixItem = {
  ...edge,
  kind: "tier2a",
  status: "ready",
  change_id: "tier2a-0123456789ab",
  title: "Hybrid key exchange in server.go",
  pr_url: "",
  files: ["server.go"],
  finding_ids: ["f3"],
  detail: "",
};
const tier1: FixItem = {
  ...gateway,
  kind: "tier1",
  status: "pr_open",
  change_id: "",
  title: "Tier 1 fixes (3 verified)",
  pr_url: "https://github.com/acme/gateway/pull/12",
  files: ["app/util.py"],
  finding_ids: ["f4"],
  detail: "",
};
const blocked: FixItem = {
  ...edge,
  kind: "blocked",
  status: "blocked",
  change_id: "",
  title: "Tier 2 not applied: ECDH",
  pr_url: "",
  files: ["nginx.conf"],
  finding_ids: ["f5"],
  detail: "Set tier2.auto_pr: true in quantumpatch.yaml",
};
const PR_URL = "https://github.com/acme/gateway/pull/13";

function fixesPage(items: FixItem[]): FixesPage {
  const count = (status: FixItem["status"]) => items.filter((i) => i.status === status).length;
  return { items, counts: { ready: count("ready"), pr_open: count("pr_open"), blocked: count("blocked"), done: count("done") } };
}

/** Serve these fixes. The returned object can be changed mid-test, as a real server's answer would. */
async function serve(page: Page, items: FixItem[]) {
  const state = { items };
  await page.route("**/api/fixes", (r) => r.fulfill({ json: fixesPage(state.items) }));
  return state;
}

const card = (page: Page, title: string) => page.getByRole("listitem").filter({ hasText: title });
const openButton = { name: "Open Tier 2 pull request" };

// No fixtures here: the page, the session and /api/fixes are the real ones.
test("the workspace menu leads to the page, which starts empty", async ({ page }) => {
  await page.goto("/app");
  const answer = page.waitForResponse((r) => new URL(r.url()).pathname === "/api/fixes");
  const link = page.getByRole("navigation", { name: "Workspace" }).getByRole("link", { name: "Fixes & PRs" });
  await link.click();
  expect((await answer).status()).toBe(200);
  await expect(link).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Fixes & pull requests" })).toBeVisible();
  await expect(page.getByText("No fixes yet.")).toBeVisible();
});

test("fixes are grouped by repository and each says where it stands", async ({ page }, info) => {
  await serve(page, [config, agent, tier1, blocked]);
  await page.goto("/app/fixes");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["acme/edge", "acme/gateway"]);
  await expect(page.getByRole("list", { name: "Fix counts" }).getByRole("listitem")).toHaveText([
    "Ready for a pull request: 2",
    "Pull request open: 1",
    "Not applied: 1",
    "Nothing to open: 0",
  ]);

  const ready = card(page, agent.title);
  await expect(ready.getByText("Tier 2b · in-repo (beta)")).toBeVisible();
  await expect(ready.getByText("Beta: an AI wrote this change.", { exact: false })).toBeVisible();
  await expect(ready.getByRole("link", { name: "Give feedback" })).toHaveAttribute("href", /template=tier2_feedback\.yml$/);
  await expect(card(page, config.title).getByText("Preview: a rule-based change", { exact: false })).toBeVisible();
  await expect(ready.getByText(agent.summary!)).toBeVisible(); // AI-written text is shown as text, never as HTML
  await expect(ready.getByText("New signing stays off until JWT_MLDSA_ENABLED is turned on", { exact: false })).toBeVisible();
  await expect(ready.getByRole("link", { name: "View scan" })).toHaveAttribute("href", "/scan/scan_gateway");
  await expect(ready.getByRole("button", openButton)).toBeVisible();

  await expect(card(page, tier1.title).getByRole("link", { name: "View pull request" })).toHaveAttribute("href", tier1.pr_url);
  await expect(card(page, tier1.title).getByRole("button", openButton)).toHaveCount(0);
  await expect(card(page, tier1.title).getByRole("link", { name: "Give feedback" })).toHaveCount(0);
  await expect(card(page, blocked.title).getByText(blocked.detail)).toBeVisible();
  await expect(card(page, blocked.title).getByRole("button", openButton)).toHaveCount(0);
  await info.attach("Fixes & PRs", { body: await page.screenshot({ fullPage: true, path: info.outputPath("fixes.png") }), contentType: "image/png" });
});

test("opening a pull request sends that one change and updates its card", async ({ page, context }) => {
  await context.route("https://github.com/**", (r) => r.fulfill({ contentType: "text/html", body: "pull request" }));
  const state = await serve(page, [config, agent]);
  const requests: unknown[] = [];
  await page.route("**/api/scans/*/tier2-pr", async (r) => {
    requests.push([r.request().method(), new URL(r.request().url()).pathname, r.request().postDataJSON()]);
    state.items = [config, { ...agent, status: "pr_open", pr_url: PR_URL }];
    await r.fulfill({ json: { scan_id: agent.scan_id, pr_url: PR_URL, branch_name: "b", title: "t" } });
  });
  await page.goto("/app/fixes");
  const popup = context.waitForEvent("page");
  await card(page, agent.title).getByRole("button", openButton).click();
  await expect(await popup).toHaveURL(PR_URL);
  await expect(card(page, agent.title).getByRole("link", { name: "View pull request" })).toHaveAttribute("href", PR_URL);
  await expect(card(page, agent.title).getByRole("button", openButton)).toHaveCount(0);
  await expect(card(page, config.title).getByRole("button", openButton)).toBeVisible();
  expect(requests).toEqual([["POST", "/api/scans/scan_gateway/tier2-pr", { change: "tier2b-jwt-EdDSA" }]]);
});

test("a refused pull request says why and can be tried again", async ({ page }) => {
  const why = "server.go changed on main since this scan; rescan and rerun the fix.";
  await serve(page, [config]);
  await page.route("**/api/scans/*/tier2-pr", (r) => r.fulfill({ status: 409, json: { detail: why, code: "BASE_CHANGED" } }));
  await page.goto("/app/fixes");
  await page.getByRole("button", openButton).click();
  await expect(page.getByText(why)).toBeVisible();
  await expect(page.getByRole("button", openButton)).toBeEnabled();
});

test("a viewer sees the fixes but gets no button to open them", async ({ page }) => {
  await page.route("**/api/auth/me", async (r) => {
    const response = await r.fetch();
    const session = await response.json();
    await r.fulfill({ response, json: { ...session, active_org: { ...session.active_org, role: "viewer" } } });
  });
  await serve(page, [agent]);
  await page.goto("/app/fixes");
  await expect(card(page, agent.title).getByRole("link", { name: "View scan" })).toBeVisible();
  await expect(page.getByRole("button", openButton)).toHaveCount(0);
});

test("a failed load offers another try", async ({ page }) => {
  let down = true;
  await page.route("**/api/fixes", (r) =>
    down ? r.fulfill({ status: 500, json: { detail: "down", code: "INTERNAL" } }) : r.fulfill({ json: fixesPage([tier1]) }),
  );
  await page.goto("/app/fixes");
  await expect(page.getByText("Couldn’t load fixes.")).toBeVisible();
  down = false;
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(card(page, tier1.title)).toBeVisible();
});

test.describe("signed out", () => {
  test.use({ storageState: SIGNED_OUT });
  test("sign-in returns to the page", async ({ page }) => {
    await page.goto("/app/fixes");
    await expect(page).toHaveURL(/\/login\?/);
    await signIn(page, ADMIN.email, ADMIN.password);
    await expect(page).toHaveURL("/app/fixes");
    await expect(page.getByRole("heading", { name: "Fixes & pull requests" })).toBeVisible();
  });
});
