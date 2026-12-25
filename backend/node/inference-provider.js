const { URL } = require("node:url")

const DEFAULT_TIMEOUT_MS = 60_000
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"])

function providerError(code, message) {
  const error = new Error(message)
  error.code = code
  error.statusCode = 503
  return error
}

function extractText(payload) {
  if (Array.isArray(payload?.choices)) {
    const content = payload.choices[0]?.message?.content
    if (typeof content === "string" && content.trim()) return content
  }
  for (const key of ["text", "response", "message"]) {
    if (typeof payload?.[key] === "string" && payload[key].trim()) return payload[key]
  }
  throw providerError("INVALID_PROVIDER_RESPONSE", "Inference provider returned an unsupported response")
}

function createInferenceProvider({
  endpoint = process.env.DEVASSIST_INFERENCE_URL,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  fetchImpl = globalThis.fetch,
} = {}) {
  function preflight() {
    if (!endpoint) {
      throw providerError("INFERENCE_PROVIDER_NOT_CONFIGURED", "Local inference provider is not configured")
    }
    if (typeof fetchImpl !== "function") {
      throw providerError("FETCH_UNAVAILABLE", "HTTP transport is unavailable")
    }
    let url
    try {
      url = new URL(endpoint)
    } catch {
      throw providerError("INVALID_PROVIDER_URL", "Inference provider URL is invalid")
    }
    if (url.protocol !== "http:" || !LOOPBACK_HOSTS.has(url.hostname)) {
      throw providerError("NON_LOCAL_PROVIDER_BLOCKED", "Inference provider must use an HTTP loopback address")
    }
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > DEFAULT_TIMEOUT_MS) {
      throw providerError("INVALID_PROVIDER_TIMEOUT", "Inference timeout must be between 1 and 60000 ms")
    }
    return true
  }

  const infer = async function infer({ messages, maxTokens, modelId, context = {} }) {
    const ready = preflight()
    void ready
    let url = new URL(endpoint)
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), timeoutMs)
    try {
      const response = await fetchImpl(url, {
        method: "POST",
        redirect: "error",
        signal: controller.signal,
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          messages,
          max_tokens: maxTokens,
          stream: false,
          context,
          ...(modelId ? { model: modelId } : {}),
        }),
      })
      if (!response.ok) {
        throw providerError("INFERENCE_PROVIDER_HTTP_ERROR", `Local inference provider returned HTTP ${response.status}`)
      }
      let raw
      try {
        raw = await response.text()
      } catch {
        throw providerError("INVALID_PROVIDER_RESPONSE", "Inference provider response could not be read")
      }
      if (Buffer.byteLength(raw, "utf8") > 1_048_576) {
        throw providerError("INVALID_PROVIDER_RESPONSE", "Inference provider response exceeded 1 MiB")
      }
      let payload
      try {
        payload = JSON.parse(raw)
      } catch {
        throw providerError("INVALID_PROVIDER_RESPONSE", "Inference provider returned invalid JSON")
      }
      return extractText(payload)
    } catch (error) {
      if (error?.code) throw error
      if (error?.name === "AbortError") {
        throw providerError("INFERENCE_PROVIDER_TIMEOUT", "Local inference provider timed out")
      }
      throw providerError("INFERENCE_PROVIDER_UNAVAILABLE", "Local inference provider is unavailable")
    } finally {
      clearTimeout(timeout)
    }
  }
  infer.preflight = preflight
  return infer
}

module.exports = { DEFAULT_TIMEOUT_MS, createInferenceProvider, extractText }
