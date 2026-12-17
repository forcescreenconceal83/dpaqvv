import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";

const hooks = registerHooks({   // the "@/lib/..." alias, as in organization.test.mjs
  resolve(specifier, context, next) {
    if (specifier.startsWith("@/lib/")) {
      return { url: new URL("../src/" + specifier.slice(2) + ".ts", import.meta.url).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
const { budgetText, inUseText, limitsText, providerInput, testStatus, usd } = await import("../src/lib/llm-providers.ts");
hooks.deregister();

const settings = (in_use, budget = {}) => ({
  providers: [], in_use: { model: "", reason: "", budget_usd: null, ...in_use },
  budget: { monthly_budget_usd: 5, plan_budget_usd: 5, spent_this_month_usd: 1.5, ...budget },
  server: { can_store_keys: true, platform_key_available: true, private_urls_allowed: false },
});

function form(values) {
  const f = new FormData();
  for (const [k, v] of Object.entries(values)) f.set(k, v);
  return f;
}

test("editing with an empty key field keeps the stored key; adding sends it", () => {
  const values = { preset: "openai", label: " Mine ", base_url: "https://api.openai.com/v1", api_key: "",
    fast_model: "m-fast", strong_model: "", fast_input_cost_per_1m: "0.4", strong_output_cost_per_1m: "" };
  const edit = providerInput(form(values), true);
  assert.equal("api_key" in edit, false);
  assert.equal(edit.label, "Mine");
  assert.equal(edit.strong_model, "m-fast");           // empty strong model = the fast one
  assert.equal(edit.fast_input_cost_per_1m, 0.4);
  assert.equal("strong_output_cost_per_1m" in edit, false);
  assert.equal(providerInput(form(values), false).api_key, "");
  assert.equal(providerInput(form({ ...values, api_key: " sk-1 " }), true).api_key, "sk-1");
});

test("what the page says about the AI in use and the budget", () => {
  assert.match(inUseText(settings({ source: "org", model: "gpt-x via your organization's provider" })), /your provider \(gpt-x\)/);
  assert.match(inUseText(settings({ source: "platform", model: "g via the server's provider" })), /this server's AI \(g\)/);
  assert.match(inUseText(settings({ source: "none", reason: "no AI provider configured" })), /without AI \(no AI provider configured\)/);
  assert.equal(budgetText(settings({ source: "platform", budget_usd: 5 })), "$1.50 of $5.00 spent this month.");
  assert.equal(budgetText(settings({ source: "org", budget_usd: null })), "$1.50 spent this month, no cap on your own key.");
  assert.match(budgetText(settings({ source: "none", reason: "this month's AI budget ($5.00) is used up" })), /used up/);
  assert.equal(budgetText(settings({ source: "none", reason: "no AI provider configured" })), "$1.50 spent this month.");
  assert.equal(usd(0.0123), "$0.0123");
  assert.equal(usd(0), "$0.00");
});

test("connection test status", () => {
  assert.equal(testStatus({ last_test_ok: true, last_tested_at: "x" }).tone, "ok");
  assert.equal(testStatus({ last_test_ok: false, last_tested_at: "x" }).tone, "bad");
  assert.equal(testStatus({ last_test_ok: null, last_tested_at: null }).text, "Not tested");
});

test("rate limits are sent as whole non-negative numbers and described in words", () => {
  const input = providerInput(form({ preset: "gemini", label: "g", base_url: "https://x", fast_model: "m",
    requests_per_minute: "10", tokens_per_minute: "250000.7", max_concurrency: "-3" }), true);
  assert.equal(input.requests_per_minute, 10);
  assert.equal(input.tokens_per_minute, 250000);
  assert.equal(input.max_concurrency, 0);
  assert.equal(providerInput(form({ fast_model: "m" }), true).requests_per_minute, undefined);  // untouched on edit
  assert.equal(limitsText({ requests_per_minute: 10, tokens_per_minute: 250000, max_concurrency: 1 }),
    "Paced: 10 requests/min, 250,000 tokens/min, one call at a time");
  assert.equal(limitsText({}), "");
});
