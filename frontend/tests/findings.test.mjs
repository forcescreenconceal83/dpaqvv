import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const hooks = registerHooks({
  resolve(spec, ctx, next) {
    if (spec.startsWith("@/lib/")) return next(new URL("../src/" + spec.slice(2) + ".ts", import.meta.url).href, ctx);
    if (spec === "./findings" || spec === "./mockData") return next(spec + ".ts", ctx);
    return next(spec, ctx);
  },
});
const { findingsParams, findingsUrl, labelFor } = await import("../src/lib/findings.ts");
const { sampleFindings } = await import("../src/lib/sample-findings.ts");
hooks.deregister();

function change(p, k, v) {
  return findingsParams(new URL(findingsUrl(p, k, v), "https://example.test").search);
}
test("default status, explicit all, repeated selections and pagination survive navigation", () => {
  let p = findingsParams("wave=1&offset=50&repo=x%2By%26z");
  assert.equal(p.get("status"), "open");
  p = change(p, "status", "open");
  assert.equal(p.has("status"), false);
  assert.equal(p.has("offset"), false);
  p = change(p, "wave", "2");
  assert.deepEqual(p.getAll("wave"), ["1", "2"]);
  assert.equal(p.get("repo"), "x+y&z");
  assert.equal(change(p, "offset", "50").get("offset"), "50");
  assert.deepEqual(change(p, "wave", "1").getAll("wave"), ["2"]);
  assert.equal(change(p, "status", "fixed").get("status"), "fixed");
});
test("only supported query values reach the API", () => {
  const p = findingsParams(
    "severity=high&severity=high&severity=none&sort=bad&wave=4&offset=-1&unknown=x&q=+rsa+&limit=999",
  );
  assert.deepEqual(Object.fromEntries(p), { severity: "high", status: "open", q: "rsa" });
  assert.equal(labelFor("tier", "tier_2c"), "Tier 2c · migrate");
  assert.equal(labelFor("tier", "tier_2a"), "Tier 2a · config (preview)");
  assert.equal(new URLSearchParams(findingsParams("tier=tier_2a")).get("tier"), "tier_2a");
});
test("sample counts ignore their own filter and respect other filters", () => {
  const all = sampleFindings(findingsParams("wave=1"));
  const high = sampleFindings(findingsParams("wave=1&severity=high"));
  assert.ok(high.total > 0 && high.total < all.total);
  assert.deepEqual(high.facets.severity, all.facets.severity);
  assert.ok(high.items.every((f) => f.migration_wave === 1 && f.severity === "high"));
  const page = sampleFindings(new URLSearchParams("limit=1&offset=1"));
  const full = sampleFindings(new URLSearchParams());
  assert.equal(page.items[0].id, full.items[1].id);
  assert.equal(full.total, new Set(full.items.map((f) => f.id)).size);
});
