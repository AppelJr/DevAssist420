"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function boot(fetchImpl) {
  const store = new Map();
  const requests = [];
  class CustomEvent { constructor(type, init) { this.type = type; this.detail = init && init.detail; } }
  class FakeWebSocket {
    send(data) { requests.push(JSON.parse(data)); }
  }
  const window = {
    localStorage: {
      getItem: (key) => store.has(key) ? store.get(key) : null,
      setItem: (key, value) => store.set(key, String(value))
    },
    location: { href: "http://127.0.0.1:9898/" },
    CustomEvent,
    dispatchEvent: () => true,
    WebSocket: FakeWebSocket,
    fetch: fetchImpl || (async (input) => ({ ok: true, url: String(input) }))
  };
  const context = { window, URL, CustomEvent, Promise, Error, JSON, Object, Array, String, Number, Math, RegExp, AbortController };
  vm.runInNewContext(fs.readFileSync(require.resolve("./provider-access-policy.js"), "utf8"), context);
  return { policy: window.SGKProviderPolicy, store, window, requests };
}

test("v1.2.0 defaults allow xAI, Local, OpenAI, Anthropic and Custom", () => {
  const { policy } = boot();
  for (const provider of ["xAI", "Local", "OpenAI", "Anthropic", "Custom"]) assert.equal(policy.isAllowed(provider), true);
});

test("default-block providers and unknown identities are denied", () => {
  const { policy } = boot();
  for (const provider of ["Google", "Meta", "Mistral", "Cohere", "Perplexity", "Together", "Fireworks", "Groq", "AWS", "Azure", "Vercel", "mystery-provider"]) {
    assert.equal(policy.isAllowed(provider), false, provider);
  }
});

test("owner override persists and changes the live decision", () => {
  const { policy, store } = boot();
  assert.equal(policy.set("OpenAI", "BLOCK"), true);
  assert.equal(policy.isAllowed("OpenAI"), false);
  assert.equal(policy.set("Google", "ALLOW"), true);
  assert.equal(policy.isAllowed("Google"), true);
  const saved = JSON.parse(store.get("sgk_provider_policy_v1"));
  assert.equal(saved.overrides.OpenAI, "BLOCK");
  assert.equal(saved.overrides.Google, "ALLOW");
});

test("tunables enforce integer bounds and persist", () => {
  const { policy, store } = boot();
  assert.equal(policy.setTunable("retry_limit", 4), true);
  assert.equal(policy.setTunable("lane_timeout", 0), false);
  assert.equal(policy.setTunable("watcher_interval", 45), true);
  const saved = JSON.parse(store.get("sgk_provider_policy_v1"));
  assert.equal(saved.tunables.retry_limit, 4);
  assert.equal(saved.tunables.watcher_interval, 45);
});

test("provider API fetch is denied after owner blocks its silo", async () => {
  const { policy, window } = boot();
  policy.set("Anthropic", "BLOCK");
  await assert.rejects(window.fetch("https://api.anthropic.com/v1/messages"), /PROVIDER_POLICY_BLOCKED/);
  const allowed = await window.fetch("https://api.x.ai/v1/chat/completions");
  assert.equal(allowed.ok, true);
});

test("unknown provider WebSocket route is denied", () => {
  const { window } = boot();
  const ws = new window.WebSocket();
  assert.throws(() => ws.send(JSON.stringify({ type: "ai_chat", agent: "unregistered-provider" })), /PROVIDER_POLICY_BLOCKED/);
  assert.doesNotThrow(() => ws.send(JSON.stringify({ type: "ai_chat", agent: "grok" })));
});

test("custom provider registration requires HTTPS and creates a scoped route", () => {
  const { policy } = boot();
  assert.equal(policy.registerCustomProvider("private-model", "http://model.example/v1"), false);
  assert.equal(policy.registerCustomProvider("private-model", "https://model.example/v1"), true);
  assert.equal(policy.isAllowed("private-model"), true);
  assert.equal(policy.providerForHost("model.example"), "private-model");
  assert.equal(policy.set("Custom", "BLOCK"), true);
  assert.equal(policy.isAllowed("private-model"), false);
});

test("blocking a provider aborts its tracked in-flight browser request", async () => {
  const { policy, window } = boot((input, init) => new Promise((resolve, reject) => {
    init.signal.addEventListener("abort", () => reject(new Error("request aborted")), { once: true });
  }));
  const pending = window.fetch("https://api.anthropic.com/v1/messages");
  policy.set("Anthropic", "BLOCK");
  await assert.rejects(pending, /request aborted/);
});

test("regional cloud provider API hosts resolve to their blocked silo", () => {
  const { policy } = boot();
  assert.equal(policy.providerForHost("bedrock-runtime.us-east-1.amazonaws.com"), "AWS");
  assert.equal(policy.providerForHost("tenant.openai.azure.com"), "Azure");
});
