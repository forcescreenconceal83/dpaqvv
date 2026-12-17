import assert from "node:assert/strict";
import test from "node:test";
import { describeScopes, scopesToSend } from "../src/lib/api-key-scopes.ts";

test("scopes are described in plain words", () => {
  assert.equal(describeScopes(["*"]), "all scopes");
  assert.equal(describeScopes(["read"]), "read only");
  assert.equal(describeScopes(["read", "scan", "fix"]), "read, run scans, apply fixes");
  assert.equal(describeScopes(["manage", "read"]), "read, manage settings");
  assert.equal(describeScopes(undefined), "read only");
});

test("the request always includes read and only known scopes, in a fixed order", () => {
  assert.deepEqual(scopesToSend([]), ["read"]);
  assert.deepEqual(scopesToSend(["fix", "scan"]), ["read", "scan", "fix"]);
  assert.deepEqual(scopesToSend(["manage", "*", "admin"]), ["read", "manage"]);
});
