import assert from "node:assert/strict";
import test from "node:test";
import { notifySessionChange, onSessionChange } from "../src/lib/session-events.ts";

test("changes refresh other tabs without sending account data or resetting the sender", async (t) => {
  const channels = [];
  const original = globalThis.BroadcastChannel;
  globalThis.BroadcastChannel = class extends original {
    constructor(name) {
      super(name);
      channels.push(this);
    }
  };
  t.after(() => {
    for (const channel of channels) channel.close();
    globalThis.BroadcastChannel = original;
  });
  const refresh = t.mock.fn();
  const stop = onSessionChange(refresh);
  const other = new BroadcastChannel("qp-session");
  const message = new Promise((resolve) => { other.onmessage = (event) => resolve(event.data); });
  notifySessionChange();
  assert.equal(await message, "refresh");
  assert.equal(refresh.mock.callCount(), 0);
  channels[0].dispatchEvent(new MessageEvent("message", { data: "refresh" }));
  assert.equal(refresh.mock.callCount(), 1);
  stop();
  channels[0].dispatchEvent(new MessageEvent("message", { data: "refresh" }));
  assert.equal(refresh.mock.callCount(), 1);
});
