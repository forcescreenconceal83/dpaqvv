import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const hooks = registerHooks({
  // the "@/lib/..." alias, as in organization.test.mjs
  resolve(specifier, context, next) {
    if (specifier.startsWith("@/lib/")) {
      return { url: new URL("../src/" + specifier.slice(2) + ".ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { api, normalizeFinding } = await import("../src/lib/api.ts");
const { checklist, groupChanges, recordPullRequest, savedChangeId, tier2Error, tierLabel } = await import(
  "../src/lib/tier2.ts"
);
hooks.deregister();

const config = { tier2_auto: true, syntax_ok: true, rescan_clean: true, change_id: "tier2a-123456789abc" };
const agent = { tier2_agent: true, sandbox_status: "passed", change_id: "tier2b-jwt-EdDSA" };
function row(verification = config, scan = "one", extra = {}) {
  return normalizeFinding(
    { tier2_class: verification.tier2_agent ? "in_repo" : "config", verification_json: verification, ...extra },
    scan,
  );
}

test("older findings preserve review and migration labels without inventing readiness", () => {
  const old = normalizeFinding({});
  assert.equal(old.tier2_class, "");
  assert.equal(old.tier2_reason, "");
  assert.deepEqual(old.tier2_preconditions, []);
  assert.equal(tierLabel(old), "Tier 2 · review");
  assert.equal(tierLabel(normalizeFinding({ fix_tier: "tier_1_auto" })), "Tier 1 · auto");
  assert.equal(tierLabel(row()), "Tier 2a · config (preview)");
  assert.equal(tierLabel(row(agent)), "Tier 2b · in-repo (beta)");
  for (const fields of [
    { data_impact: "stored" },
    { data_impact: "external" },
    { tier2_class: "cross_boundary" },
  ]) {
    assert.equal(tierLabel(normalizeFinding(fields)), "Tier 2c · migrate");
  }
});

const policy = { id: "policy", label: "Allowed", status: "unmet" };
const library = { id: "library", label: "OpenSSL", status: "unknown" };
const evaluate = (...checks) =>
  checklist(normalizeFinding({ tier2_class: "config", tier2_preconditions: checks }));
test("readiness requires a complete, nonempty checklist", () => {
  const met = { ...policy, status: "met" };
  assert.equal(evaluate().ready, false);
  assert.equal(evaluate(met).ready, true);
  for (const bad of [null, { status: "met" }, { ...policy, status: "unexpected" }]) {
    const result = evaluate(met, bad);
    assert.equal(result.ready, false);
    assert.equal(result.blockers[0].status, "unknown");
  }
});
test("policy and runtime hints apply only to their specific blockers", () => {
  assert.equal(evaluate(policy).policy, true);
  assert.equal(evaluate({ ...policy, detail: "allowed_classes excludes config" }).policy, false);
  assert.equal(evaluate(policy, library).policy, false);
  assert.equal(evaluate(policy, library).openssl, true);
  assert.equal(evaluate({ ...library, label: "Go" }).openssl, false);
});
test("only verified, saved changes can open pull requests", () => {
  for (const v of [config, agent]) {
    assert.equal(savedChangeId(row(v)), v.change_id);
    for (const failure of [
      { skipped: true },
      { reverted: true },
      { sandbox_ok: false },
      { sandbox: "failed" },
      { sandbox_status: "failed" },
      { change_id: "" },
    ]) {
      assert.equal(savedChangeId(row({ ...v, ...failure })), undefined);
    }
    for (const extra of [
      { is_false_positive: true },
      { tier2_class: "cross_boundary" },
      { fix_tier: "tier_1_auto" },
    ]) {
      assert.equal(savedChangeId(row(v, "one", extra)), undefined);
    }
  }
  for (const v of [
    { ...config, syntax_ok: false },
    { ...config, rescan_clean: false },
    { ...agent, sandbox_status: "skipped" },
    { ...agent, change_id: config.change_id },
    { ...config, change_id: agent.change_id },
  ]) {
    assert.equal(savedChangeId(row(v)), undefined);
  }
});
test("agent verification preserves switch guidance without inventing syntax results", () => {
  const guidance = { name: "SIGN", default: "off", how_to_enable: "Enable after rollout" };
  const v = row({
    ...agent,
    switch: guidance,
    changed_files: ["a.go", null],
    summary: "<test>",
  }).verification_json;
  assert.deepEqual(v.switch, guidance);
  assert.deepEqual(v.changed_files, ["a.go"]);
  assert.equal(v.summary, "<test>");
  assert.equal(v.syntax_ok, undefined);
  assert.equal(v.rescan_clean, undefined);
});
test("group and update all matching rows within the same scan only", () => {
  const rows = [row(agent), row(agent), row(agent, "two"), row(config)];
  assert.deepEqual(
    [...groupChanges(rows).values()].map((group) => group.length),
    [2, 1, 1],
  );
  const updated = recordPullRequest(rows, "one", agent.change_id, "https://example.org/pr");
  assert.deepEqual(
    updated.map((f) => f.verification_json.pr_url),
    ["https://example.org/pr", "https://example.org/pr", "", ""],
  );
  assert.equal(rows[0].verification_json.pr_url, "");
});
test("PR failures explain recovery and preserve GitHub setup guidance", () => {
  assert.match(tier2Error("BASE_CHANGED", ""), /rescan/i);
  assert.match(tier2Error("NOTHING_TO_PR", ""), /run fixes/i);
  for (const code of ["GITHUB_APP_NOT_LINKED", "GITHUB_APP_NOT_INSTALLED"])
    assert.equal(tier2Error(code, "Setup steps"), "Setup steps");
});
test("both classes use the unified endpoint with a change id", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ pr_url: "https://example.org/pr" }),
  );
  for (const { change_id } of [config, agent]) {
    const result = await api.openTier2Pr("scan/id", change_id);
    const [url, options] = fetch.mock.calls.at(-1).arguments;
    assert.match(String(url), /\/api\/scans\/scan%2Fid\/tier2-pr$/);
    assert.equal(options.method, "POST");
    assert.deepEqual(JSON.parse(options.body), { change: change_id });
    assert.equal(result.pr_url, "https://example.org/pr");
  }
});

test("a completed run counts each saved migration once alongside Tier 1", async (t) => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ status: "fixing" }));
  const tier1 = normalizeFinding({
    fix_tier: "tier_1_auto",
    verification_json: { syntax_ok: true, rescan_clean: true },
  });
  t.mock.method(api, "getScan", async () => ({
    id: "one",
    status: "done",
    findings: [tier1, row(agent), row(agent), row(config), row({ ...agent, reverted: true })],
  }));
  assert.equal((await api.fixScan("one")).fixed_count, 3);
});
