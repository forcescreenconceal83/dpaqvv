import assert from "node:assert/strict";
import test from "node:test";
import { normalizeSandbox, sandboxChip } from "../src/lib/sandbox.ts";

test("the sandbox chip shows passed, failed and inconclusive, nothing when it didn't run", () => {
  assert.deepEqual(sandboxChip("passed"), { label: "Build & tests ✓", tone: "ok" });
  assert.deepEqual(sandboxChip("failed"), { label: "Build & tests ✗", tone: "bad" });
  assert.equal(sandboxChip("inconclusive").tone, "muted");
  for (const s of ["unavailable", undefined, null]) assert.equal(sandboxChip(s), null);
});

test("unknown sandbox values from the API are dropped", () => {
  for (const v of ["passed", "failed", "inconclusive", "unavailable"]) assert.equal(normalizeSandbox(v), v);
  for (const v of ["PASSED", "", 1, null, undefined]) assert.equal(normalizeSandbox(v), undefined);
});
