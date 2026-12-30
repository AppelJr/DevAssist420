"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { createInferenceProvider, extractText } = require("./inference-provider");

test("refuses to run when the local inference endpoint is not configured", async () => {
  const infer = createInferenceProvider({ endpoint: "" });
  await assert.rejects(
    () => infer({ messages: [{ role: "user", content: "hello" }], maxTokens: 128 }),
    (error) => error.code === "INFERENCE_PROVIDER_NOT_CONFIGURED"
  );
});

test("blocks non-loopback endpoints before opening a network connection", async () => {
  const infer = createInferenceProvider({ endpoint: "https://example.com/v1/chat" });
  await assert.rejects(
    () => infer({ messages: [{ role: "user", content: "hello" }], maxTokens: 128 }),
    (error) => error.code === "NON_LOCAL_PROVIDER_BLOCKED"
  );
});

test("extracts supported response shapes", () => {
  assert.equal(extractText({ choices: [{ message: { content: "one" } }] }), "one");
  assert.equal(extractText({ text: "two" }), "two");
  assert.equal(extractText({ response: "three" }), "three");
  assert.equal(extractText({ message: "four" }), "four");
  assert.throws(() => extractText({ choices: [] }), (error) => error.code === "INVALID_PROVIDER_RESPONSE");
});
