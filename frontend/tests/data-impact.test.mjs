import assert from "node:assert/strict";
import test from "node:test";
import { isTier2c, normalizeDataImpact } from "../src/lib/data-impact.ts";

test("only stored or external data impact makes a Tier-2 finding Tier 2c", () => {
  assert.equal(isTier2c({ fix_tier: "tier_2_review", data_impact: "stored" }), true);
  assert.equal(isTier2c({ fix_tier: "tier_2_review", data_impact: "external" }), true);
  assert.equal(isTier2c({ fix_tier: "tier_2_review", data_impact: "" }), false);   // RSA, ECDSA...
  assert.equal(isTier2c({ fix_tier: "tier_2_review" }), false);                    // older records
  assert.equal(isTier2c({ fix_tier: "tier_1_auto", data_impact: "none" }), false);
});

test("unknown data impact values from the API become empty", () => {
  for (const v of ["stored", "external", "none"]) assert.equal(normalizeDataImpact(v), v);
  for (const v of [undefined, null, "", "STORED", 3, "<script>"]) assert.equal(normalizeDataImpact(v), "");
});
