import assert from "node:assert/strict";
import test from "node:test";
import { takeEmailToken } from "../src/lib/email-link.ts";
import { safeNext } from "../src/lib/auth-routing.ts";

function openLink(suffix) {
  const location = new URL("https://example.org/reset-password" + suffix);
  const history = {
    replaceState(state, title, path) {
      assert.equal(state, null);
      assert.equal(path, "/reset-password");
      location.href = new URL(path, location).href;
    },
  };
  const token = takeEmailToken({ location, history });
  assert.equal(location.href, "https://example.org/reset-password");
  assert.equal(takeEmailToken({ location, history }), null);
  return token;
}

test("email tokens leave history immediately and cannot be read twice", () => {
  assert.equal(openLink("#token=a_B-12"), "a_B-12");
});

test("missing, duplicate, malformed, oversized and query-string tokens are rejected", () => {
  for (const suffix of ["", "?token=secret", "#token=", "#token=x&token=y", "#token=%20", "#token=" + "x".repeat(201)]) {
    assert.equal(openLink(suffix), null);
  }
});

test("login can return to resend verification without forwarding any token", () => {
  assert.equal(safeNext("/verify-email"), "/verify-email");
  assert.equal(safeNext("/verify-email#token=secret"), "/app");
  assert.equal(safeNext("/verify-email?token=secret"), "/app");
});
