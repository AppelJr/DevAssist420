const test = require("node:test")
const assert = require("node:assert/strict")
const { createInferenceProvider, extractText } = require("./inference-provider")

test("refuses to run when no local inference provider is configured", async () => {
  const infer = createInferenceProvider({ endpoint: undefined })
  await assert.rejects(
    () => infer({ messages: [{ role: "user", content: "hello" }], maxTokens: 128 }),
    (error) => error.code === "INFERENCE_PROVIDER_NOT_CONFIGURED",
  )
})

test("blocks non-loopback provider URLs before network access", async () => {
  let called = false
  const infer = createInferenceProvider({
    endpoint: "https://example.invalid/v1/chat",
    fetchImpl: async () => { called = true; throw new Error("must not be called") },
  })
  await assert.rejects(
    () => infer({ messages: [{ role: "user", content: "hello" }], maxTokens: 128 }),
    (error) => error.code === "NON_LOCAL_PROVIDER_BLOCKED",
  )
  assert.equal(called, false)
})

test("sends bounded non-streaming chat payload to the configured loopback provider", async () => {
  let request
  const infer = createInferenceProvider({
    endpoint: "http://127.0.0.1:9899/v1/chat",
    fetchImpl: async (url, options) => {
      request = { url: String(url), options, body: JSON.parse(options.body) }
      return { ok: true, text: async () => JSON.stringify({ choices: [{ message: { content: "local answer" } }] }) }
    },
  })
  const answer = await infer({
    messages: [{ role: "user", content: "hello" }],
    maxTokens: 256,
    modelId: "local-text",
    context: { session: "test" },
  })
  assert.equal(answer, "local answer")
  assert.equal(request.url, "http://127.0.0.1:9899/v1/chat")
  assert.equal(request.options.method, "POST")
  assert.equal(request.options.redirect, "error")
  assert.deepEqual(request.body, {
    messages: [{ role: "user", content: "hello" }],
    max_tokens: 256,
    stream: false,
    context: { session: "test" },
    model: "local-text",
  })
})

test("normalizes supported provider response shapes", () => {
  assert.equal(extractText({ text: "one" }), "one")
  assert.equal(extractText({ response: "two" }), "two")
  assert.equal(extractText({ message: "three" }), "three")
})

test("rejects inference responses larger than 1 MiB", async () => {
  const infer = createInferenceProvider({
    endpoint: "http://127.0.0.1:9899/v1/chat",
    fetchImpl: async () => ({ ok: true, text: async () => "x".repeat(1_048_577) }),
  })
  await assert.rejects(
    () => infer({ messages: [{ role: "user", content: "hello" }], maxTokens: 128 }),
    (error) => error.code === "INVALID_PROVIDER_RESPONSE",
  )
})

test("rejects malformed provider responses", () => {
  assert.throws(() => extractText({ choices: [] }), (error) => error.code === "INVALID_PROVIDER_RESPONSE")
})
