import assert from "node:assert/strict";
import test from "node:test";
import { ApiError, request } from "../src/lib/http.ts";

test("session writes use the current CSRF cookie and preserve caller headers", async (t) => {
  globalThis.document = { cookie: "other_qp_csrf=wrong; qp_csrf=first; theme=dark" };
  t.after(() => { delete globalThis.document; });
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true }));
  for (const method of ["GET", "HEAD", "OPTIONS", "POST", "put", "PATCH", "DELETE"]) {
    await request("/api/example", { method, headers: new Headers({ Accept: "application/json" }) });
    const [path, init] = fetch.mock.calls.at(-1).arguments;
    assert.equal(path, "/api/example");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.cache, "no-store");
    assert.equal(init.headers.get("Accept"), "application/json");
    assert.equal(init.headers.has("X-API-Key"), false);
    const safe = ["GET", "HEAD", "OPTIONS"].includes(method);
    assert.equal(init.headers.get("X-CSRF-Token"), safe ? null : method === "POST" ? "first" : "second");
    if (method === "POST") document.cookie = "qp_csrf=second";
  }
});

test("login works without a CSRF cookie and requests reject external URLs", async (t) => {
  t.mock.method(globalThis, "fetch", async (_, init) => {
    assert.equal(init.headers.has("X-CSRF-Token"), false);
    assert.equal(init.headers.get("Content-Type"), "application/json");
    return Response.json({ ok: true });
  });
  assert.deepEqual(await request("/api/auth/login", { method: "POST", body: "{}" }), { ok: true });
  await assert.rejects(request("https://example.org/api/test"), TypeError);
  await assert.rejects(request("//example.org/api/test"), TypeError);
});

test("preserves backend errors and handles non-JSON proxy failures", async (t) => {
  const error = { detail: "Invalid token", code: "CSRF_TOKEN_INVALID" };
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json(error, { status: 403 }));
  await assert.rejects(request("/api/example"), { ...error, status: 403, name: ApiError.name });
  fetch.mock.mockImplementation(async () => new Response("Bad gateway", { status: 502 }));
  await assert.rejects(request("/api/example"), { code: "HTTP_502", status: 502 });
});

test("only protected 401s signal a session recheck", async (t) => {
  globalThis.window = new EventTarget();
  t.after(() => { delete globalThis.window; });
  const recheck = t.mock.fn();
  window.addEventListener("qp:session-invalid", recheck);
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 401 }));
  for (const path of ["/api/auth/me", "/api/auth/login"]) {
    await assert.rejects(request(path), { status: 401 });
  }
  assert.equal(recheck.mock.callCount(), 0);
  await assert.rejects(request("/api/scans/1/events?after_id=0"), { status: 401 });
  assert.equal(recheck.mock.callCount(), 1);
  for (const status of [403, 503]) {
    fetch.mock.mockImplementation(async () => new Response(null, { status }));
    await assert.rejects(request("/api/scans"), { status });
  }
  assert.equal(recheck.mock.callCount(), 1);
});
