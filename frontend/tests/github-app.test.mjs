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
const { returnMessage } = await import("../src/lib/github-app.ts");
hooks.deregister();

test("coming back from GitHub shows what happened", () => {
  assert.deepEqual(returnMessage("?connected=acme"), { ok: true, text: "Connected GitHub (acme)." });
  assert.equal(returnMessage("?error=github_app_not_admin").ok, false);
  assert.match(returnMessage("?error=github_app_not_admin").text, /owner of that GitHub organization/);
  assert.match(returnMessage("?error=<script>").text, /didn’t work/);   // unknown codes never echo the value
  assert.equal(returnMessage(""), null);
  assert.equal(returnMessage("?next=/app"), null);
});
