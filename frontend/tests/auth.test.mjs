import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

// Node's native TypeScript loader doesn't resolve Next.js path aliases.
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@/lib/http") {
      return { url: new URL("../src/lib/http.ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const {
  authenticate, requestPasswordReset, resetPassword, verifyEmail, resendVerification,
  previewInvite, acceptInvite, startGitHub,
  listSessions, revokeSession, logoutAll, changePassword, disconnectGitHub, switchOrganization,
} = await import("../src/lib/auth.ts");
hooks.deregister();

function form() {
  const data = new FormData();
  data.set("email", " user@example.org ");
  data.set("password", " keep spaces ");
  data.set("name", " Example ");
  data.set("org_name", " ");
  return data;
}

test("password requests send the fields for each endpoint and confirm the session", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async (path) =>
    Response.json(path === "/api/auth/me" ? { auth_method: "session" } : {}),
  );
  for (const entry of ["/setup", "/signup", "/login"]) {
    await authenticate(entry, form());
    const [path, init] = fetch.mock.calls.at(-2).arguments;
    assert.equal(path, "/api/auth" + entry);
    assert.equal(init.method, "POST");
    assert.deepEqual(JSON.parse(init.body), {
      email: "user@example.org",
      password: " keep spaces ",
      ...(entry === "/login" ? {} : { name: "Example", org_name: "" }),
    });
    assert.equal(fetch.mock.calls.at(-1).arguments[0], "/api/auth/me");
  }
});

test("blocked cookies cannot produce a successful sign-in", async (t) => {
  t.mock.method(globalThis, "fetch", async (path) =>
    path === "/api/auth/me" ? new Response(null, { status: 401 }) : Response.json({}),
  );
  await assert.rejects(authenticate("/login", form()), { code: "SESSION_NOT_SAVED" });
});

test("lockout and credential failures preserve the backend message without retrying", async (t) => {
  for (const [status, code] of [[429, "TOO_MANY_ATTEMPTS"], [401, "INVALID_CREDENTIALS"]]) {
    const detail = "Sign-in failed";
    const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ code, detail }, { status }));
    await assert.rejects(authenticate("/login", form()), { status, code, detail });
    assert.equal(fetch.mock.callCount(), 1);
    fetch.mock.restore();
  }
});

test("forgot password preserves the same response for any address and handles disabled email", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true, email_enabled: true }));
  const first = await requestPasswordReset(" first@example.org ");
  assert.deepEqual(first, await requestPasswordReset("second@example.org"));
  const [path, init] = fetch.mock.calls[0].arguments;
  assert.equal(path, "/api/auth/password/forgot");
  assert.equal(init.method, "POST");
  assert.deepEqual(JSON.parse(init.body), { email: "first@example.org" });
  fetch.mock.mockImplementation(async () => Response.json({ ok: true, email_enabled: false }));
  assert.equal((await requestPasswordReset("first@example.org")).email_enabled, false);
});

test("reset and verification send token only in the POST body", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true }));
  await resetPassword("reset-token", " preserve spaces ");
  await verifyEmail("verify-token");
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [path, init] }) =>
    [path, init.method, JSON.parse(init.body)]), [
    ["/api/auth/password/reset", "POST", { token: "reset-token", password: " preserve spaces " }],
    ["/api/auth/verify-email", "POST", { token: "verify-token" }],
  ]);
});

test("weak passwords, expired links and resend throttling return actionable errors without retries", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch");
  for (const [operation, code, status] of [
    [() => resetPassword("test", "short"), "WEAK_PASSWORD", 400],
    [() => resetPassword("expired", "unused"), "INVALID_TOKEN", 400],
    [() => verifyEmail("used"), "INVALID_TOKEN", 400],
    [resendVerification, "EMAIL_DISABLED", 409],
    [resendVerification, "TOO_MANY_ATTEMPTS", 429],
    [resendVerification, "SESSION_EXPIRED", 401],
  ]) {
    fetch.mock.mockImplementation(async () => Response.json({ code }, { status }));
    await assert.rejects(operation(), { code, status });
  }
  assert.equal(fetch.mock.callCount(), 6);
});

test("resend uses the current session and CSRF token without accepting an email address", async (t) => {
  globalThis.document = { cookie: "qp_csrf=sample" };
  t.after(() => { delete globalThis.document; });
  const result = { sent: false, already_verified: true };
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(result));
  assert.deepEqual(await resendVerification(), result);
  const [path, init] = fetch.mock.calls[0].arguments;
  assert.equal(path, "/api/auth/verify-email/resend");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.get("X-CSRF-Token"), "sample");
  assert.equal(init.body, undefined);
});

test("GitHub linking uses a CSRF-protected POST and invite tokens stay in the request body", async (t) => {
  globalThis.document = { cookie: "qp_csrf=sample" };
  t.after(() => { delete globalThis.document; });
  const authorize_url = "https://github.com/login/oauth/authorize?state=abc";
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ authorize_url }));
  assert.equal(await startGitHub({ intent: "link" }), authorize_url);
  await startGitHub({ intent: "invite", invite_token: "test-invite" });
  const bodies = fetch.mock.calls.map(({ arguments: [url, init] }) => {
    assert.equal(url, "/api/auth/github/start");
    assert.equal(init.method, "POST");
    assert.equal(init.headers.get("X-CSRF-Token"), "sample");
    return JSON.parse(init.body);
  });
  assert.deepEqual(bodies, [
    { intent: "link", next: "/settings/account" },
    { intent: "invite", invite_token: "test-invite", next: "/app" },
  ]);
});

test("GitHub redirects reject other hosts and unrelated GitHub pages", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch");
  for (const authorize_url of ["https://github.com.example.org/login/oauth/authorize", "https://github.com/other"]) {
    fetch.mock.mockImplementation(async () => Response.json({ authorize_url }));
    await assert.rejects(startGitHub({ intent: "link" }), { code: "INVALID_PROVIDER_URL" });
  }
});

test("invite preview and acceptance use POST bodies and confirm the active organization", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async (url) => {
    if (url === "/api/auth/me") return Response.json({ auth_method: "session", active_org: { id: "org" } });
    return Response.json({ org_id: "org" });
  });
  await previewInvite("sample");
  assert.equal(await acceptInvite("sample"), true);
  const account = { name: "Alice", password: " keep spaces " };
  assert.equal(await acceptInvite("another", account), true);
  assert.deepEqual(fetch.mock.calls.filter(({ arguments: [url] }) => url !== "/api/auth/me")
    .map(({ arguments: [url, init] }) => [url, init.method, JSON.parse(init.body)]), [
    ["/api/invites/preview", "POST", { token: "sample" }],
    ["/api/invites/accept", "POST", { token: "sample" }],
    ["/api/invites/accept", "POST", { token: "another", ...account }],
  ]);
});

test("a consumed invite is never retried when session cookies are blocked or the organization differs", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch");
  for (const session of [null, { auth_method: "session", active_org: { id: "other" } }]) {
    fetch.mock.mockImplementation(async (url) => {
      if (url === "/api/auth/me") return session ? Response.json(session) : new Response(null, { status: 401 });
      return Response.json({ org_id: "org" });
    });
    assert.equal(await acceptInvite("sample"), false);
  }
  assert.equal(fetch.mock.callCount(), 4);
});

test("revoked and mismatched invitations preserve backend errors", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ code: "INVITE_INVALID" }, { status: 404 }));
  await assert.rejects(previewInvite("expired"), { code: "INVITE_INVALID" });
  fetch.mock.mockImplementation(async () => Response.json({ code: "INVITE_EMAIL_MISMATCH" }, { status: 403 }));
  await assert.rejects(acceptInvite("mismatch"), { code: "INVITE_EMAIL_MISMATCH" });
  assert.equal(fetch.mock.callCount(), 2);
});

test("organization switch requires the requested membership and a CSRF-protected POST", async (t) => {
  globalThis.document = { cookie: "qp_csrf=sample" };
  t.after(() => { delete globalThis.document; });
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ active_org: { id: "new" } }));
  await switchOrganization("new");
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url, "/api/orgs/switch");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.get("X-CSRF-Token"), "sample");
  assert.deepEqual(JSON.parse(init.body), { org_id: "new" });
  await assert.rejects(switchOrganization("different"), { code: "ORG_SWITCH_FAILED" });
  fetch.mock.mockImplementation(async () => Response.json({ code: "ORG_NOT_FOUND" }, { status: 404 }));
  await assert.rejects(switchOrganization("removed"), { code: "ORG_NOT_FOUND" });
});

test("the current session, one device and all devices use the account endpoints", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ current: true }));
  await listSessions();
  assert.equal((await revokeSession("id/1")).current, true);
  await logoutAll();
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [url, init] }) => [url, init.method ?? "GET"]), [
    ["/api/account/sessions", "GET"],
    ["/api/account/sessions/id%2F1", "DELETE"],
    ["/api/auth/logout-all", "POST"],
  ]);
});

test("setting a first password and changing one preserve spaces and omit unrelated inputs", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ other_sessions_revoked: 2 }));
  const data = new FormData();
  data.set("email", "ignored@example.org");
  data.set("new_password", " new password ");
  for (const current of ["", " old password "]) {
    if (current) data.set("current_password", current);
    assert.equal((await changePassword(data)).other_sessions_revoked, 2);
    const [url, init] = fetch.mock.calls.at(-1).arguments;
    assert.equal(url, "/api/auth/password/change");
    assert.equal(init.method, "POST");
    assert.deepEqual(JSON.parse(init.body), { current_password: current, new_password: " new password " });
  }
});

test("GitHub disconnection preserves the server's last sign-in method guard", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ code: "LAST_SIGN_IN_METHOD" }, { status: 409 }));
  await assert.rejects(disconnectGitHub(), { code: "LAST_SIGN_IN_METHOD" });
  const [url, init] = fetch.mock.calls[0].arguments;
  assert.equal(url, "/api/account/identities/github");
  assert.equal(init.method, "DELETE");
});
