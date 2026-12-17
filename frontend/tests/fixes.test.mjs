import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith("@/lib/")) {
      return { url: new URL("../src/" + specifier.slice(2) + ".ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { byRepository, canOpenTier2, changeNote, KIND_LABELS, STATUS_LABELS } = await import("../src/lib/fixes.ts");
hooks.deregister();

const item = (over) => ({ kind: "tier2b", status: "ready", change_id: "tier2b-jwt-EdDSA", repo_key: "r1",
  repo_name: "o/a", repo_url: "https://github.com/o/a", ...over });

test("only a verified Tier 2 change without a pull request can open one", () => {
  assert.equal(canOpenTier2(item({})), true);
  assert.equal(canOpenTier2(item({ kind: "tier2a", change_id: "tier2a-0123456789ab" })), true);
  assert.equal(canOpenTier2(item({ status: "pr_open" })), false);
  assert.equal(canOpenTier2(item({ kind: "tier1", change_id: "" })), false);
  assert.equal(canOpenTier2(item({ kind: "blocked", status: "blocked", change_id: "" })), false);
  assert.equal(canOpenTier2(item({ change_id: "" })), false);
});

test("items group by repository and keep their order", () => {
  const groups = byRepository([item({ title: "a" }), item({ repo_key: "r2", repo_name: "o/b", title: "b" }),
    item({ title: "c" })]);
  assert.deepEqual(groups.map((g) => [g.repo, g.items.map((i) => i.title)]), [["o/a", ["a", "c"]], ["o/b", ["b"]]]);
});

test("labels and the note under a change", () => {
  assert.equal(STATUS_LABELS.ready, "Ready for a pull request");
  assert.equal(KIND_LABELS.tier2b, "Tier 2b · in-repo (beta)");
  assert.equal(changeNote({ kind: "tier2b", sandbox: "3 of 3 checks passed", switch: { name: "PQJWT" } }),
    "Sandbox: 3 of 3 checks passed · New signing stays off until PQJWT is turned on");
  assert.equal(changeNote({ kind: "tier2a", sandbox: "", switch: {} }), "");
});
