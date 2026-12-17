import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";
import {
  canManageMember, grantableRoles, isPersonalSettings, organizationSettings, safeNext,
} from "../src/lib/auth-routing.ts";

const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith("@/lib/")) {
      return { url: new URL("../src/" + specifier.slice(2) + ".ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const org = await import("../src/lib/organization.ts");
const { api } = await import("../src/lib/api.ts");
hooks.deregister();

test("organization settings are separate from personal settings and require membership", () => {
  assert.deepEqual(organizationSettings(), []);
  const members = "/settings/members";
  for (const role of ["viewer", "developer"]) {
    assert.deepEqual(organizationSettings(role).map((item) => item.href), [members]);
  }
  for (const role of ["owner", "admin"]) {
    const paths = organizationSettings(role).map((item) => item.href);
    assert.deepEqual(paths, [members, "/settings/invites", "/settings/api-keys", "/settings/ai-providers", "/settings/github"]);
    for (const path of paths) {
      assert.equal(isPersonalSettings(path), false);
      assert.equal(safeNext(path), path);
      assert.equal(safeNext(path + "?token=test"), "/app");
    }
  }
});

test("only owners may grant ownership or edit other owners, and the last owner stays", () => {
  assert.deepEqual(grantableRoles("owner"), ["owner", "admin", "developer", "viewer"]);
  assert.deepEqual(grantableRoles("admin"), ["admin", "developer", "viewer"]);
  assert.equal(canManageMember("owner", "owner", 1), false);
  assert.equal(canManageMember("owner", "owner", 2), true);
  assert.equal(canManageMember("admin", "owner", 2), false);
  assert.equal(canManageMember("admin", "admin", 1), true);
  for (const role of ["developer", "viewer"]) {
    assert.deepEqual(grantableRoles(role), []);
    assert.equal(canManageMember(role, "viewer", 1), false);
  }
});

test("member actions use scoped routes and CSRF, including a separate leave operation", async (t) => {
  globalThis.document = { cookie: "qp_csrf=example" };
  t.after(() => { delete globalThis.document; });
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true }));
  await org.listMembers();
  await org.changeRole("member/1", "developer");
  await org.removeMember("member/2");
  await org.leaveOrganization();
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [path, init] }) =>
    [path, init.method ?? "GET", init.headers.get("X-CSRF-Token"), init.body]), [
    ["/api/orgs/current/members", "GET", null, undefined],
    ["/api/orgs/current/members/member%2F1", "PATCH", "example", '{"role":"developer"}'],
    ["/api/orgs/current/members/member%2F2", "DELETE", "example", undefined],
    ["/api/orgs/current/leave", "POST", "example", undefined],
  ]);
});

test("an invitation link can be shared manually when email is disabled", async (t) => {
  const result = { invite_url: "https://example.org/invite#token=sample", email_sent: false };
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(result));
  assert.deepEqual(await org.inviteMember(" member@example.org ", "viewer"), result);
  await org.listInvitations();
  await org.revokeInvitation("invite/1");
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [url, init] }) => [url, init.method ?? "GET"]), [
    ["/api/orgs/current/invites", "POST"],
    ["/api/orgs/current/invites", "GET"],
    ["/api/orgs/current/invites/invite%2F1", "DELETE"],
  ]);
  assert.deepEqual(JSON.parse(fetch.mock.calls[0].arguments[1].body), { email: "member@example.org", role: "viewer" });
});

test("key creation returns a token once, list data excludes the token, and revocation uses the ID", async (t) => {
  const key = { id: "id/1", key_prefix: "qp_sample", token: "qp_sample_fake", role: "viewer", name: "CI" };
  const fetch = t.mock.method(globalThis, "fetch", async (_, init) =>
    Response.json(init.method ? key : [key]));
  const created = await api.createApiKey({ name: "CI", role: "viewer" });
  assert.equal(created.token, key.token);
  const [masked] = await api.listApiKeys();
  assert.equal(masked.key_prefix, key.key_prefix);
  assert.equal("token" in masked, false);
  await api.revokeApiKey(masked.id);
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [url, init] }) => [url, init.method ?? "GET"]), [
    ["/api/api-keys", "POST"], ["/api/api-keys", "GET"], ["/api/api-keys/id%2F1", "DELETE"],
  ]);
});

test("server role, last-owner and key quota rejections reach the UI without retries", async (t) => {
  const fetch = t.mock.method(globalThis, "fetch");
  for (const [operation, code, status] of [
    [() => org.changeRole("id", "owner"), "ROLE_TOO_HIGH", 403],
    [org.leaveOrganization, "LAST_OWNER", 409],
    [() => org.inviteMember("member@example.org", "viewer"), "ALREADY_MEMBER", 409],
    [() => api.createApiKey({ name: "CI", role: "viewer" }), "QUOTA_EXCEEDED", 403],
  ]) {
    fetch.mock.mockImplementation(async () => Response.json({ code }, { status }));
    await assert.rejects(operation(), { code, status });
  }
  assert.equal(fetch.mock.callCount(), 4);
});
