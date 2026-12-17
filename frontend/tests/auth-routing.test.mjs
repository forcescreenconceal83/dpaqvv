import assert from "node:assert/strict";
import test from "node:test";
import { isPersonalSettings, githubError, allowedEntry, authDestination, safeNext, sessionScope } from "../src/lib/auth-routing.ts";

test("first-run and sign-in redirects preserve the protected destination", () => {
  const next = "/scan/scn_123-4?tab=report&view=all";
  for (const [needsSetup, path] of [[true, "/setup"], [false, "/login"]]) {
    const url = new URL(authDestination(needsSetup, next), "https://example.org");
    assert.equal(url.pathname, path);
    assert.equal(safeNext(url.searchParams.get("next")), next);
  }
  assert.equal(safeNext("/tls"), "/tls");
});

test("rejects foreign destinations, malformed URLs, auth loops and fragments", () => {
  for (const bad of [
    null, "", "https://example.org", "//example.org/tls", "//[", "/\\example.org",
    "/%2fexample.org", "/login", "/setup", "/api/auth/me", "/tls#token=private",
  ]) assert.equal(safeNext(bad), "/app");
});

test("the data cache changes with the user, organization, role or authentication method", () => {
  const session = { auth_method: "session", user: { id: "a" }, active_org: { id: "1", role: "owner" } };
  const key = sessionScope(session);
  assert.equal(sessionScope(structuredClone(session)), key);
  for (const change of [
    { user: { id: "b" } }, { active_org: { id: "2", role: "owner" } },
    { active_org: { id: "1", role: "viewer" } }, { active_org: null }, { auth_method: "dev" },
  ]) assert.notEqual(sessionScope({ ...session, ...change }), key);
});

test("setup takes priority and registration requires explicit open signup", () => {
  for (const entry of [undefined, "/login", "/setup", "/signup"]) {
    for (const signup_mode of ["open", "invite_only"]) {
      assert.equal(allowedEntry(entry, { needs_setup: true, signup_mode }), "/setup");
      const expected = entry === "/signup" && signup_mode === "open" ? "/signup" : "/login";
      assert.equal(allowedEntry(entry, { needs_setup: false, signup_mode }), expected);
    }
  }
});

test("account linking has a safe return path and only known callback errors are displayed", () => {
  assert.equal(safeNext("/settings/account"), "/settings/account");
  assert.equal(safeNext("/settings/account?next=//example.org"), "/app");
  for (const code of ["github_cancelled", "github_state_mismatch", "github_not_linked",
    "github_link_signed_out", "github_linked_elsewhere", "invite_email_mismatch", "invite_invalid"]) {
    assert.ok(githubError(code));
  }
  assert.equal(githubError("arbitrary input"), undefined);
});

test("only personal settings can be accessed without an active organization", () => {
  for (const page of ["account", "security", "sessions"]) {
    const path = "/settings/" + page;
    assert.equal(isPersonalSettings(path), true);
    assert.equal(safeNext(path), path);
  }
  for (const path of ["/app", "/settings/members", "/settings/account/extra", "/settings/api-keys"]) {
    assert.equal(isPersonalSettings(path), false);
  }
});

test("only the two new workspace pages are valid return destinations", () => {
  for (const path of ["/app/repos", "/app/fixes", "/app/findings?severity=high&wave=2&wave=3"]) {
    assert.equal(safeNext(path), path);
    assert.equal(new URL(authDestination(false, path), "https://local.invalid").searchParams.get("next"), path);
  }
  for (const bad of ["/app/other", "/app/repos/x", "/app/findings#token", "/app/findings//example.org", "/demo"]) {
    assert.equal(safeNext(bad), "/app");
  }
});
