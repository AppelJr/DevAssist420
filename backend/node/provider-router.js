"use strict";

const net = require("node:net");

function isLoopbackUrl(value) {
  let url;
  try { url = new URL(value); } catch { return false; }
  if (url.protocol !== "http:" && url.protocol !== "https:") return false;
  const host = url.hostname.toLowerCase();
  return host === "localhost" || host === "::1" || host === "[::1]" ||
    host === "127.0.0.1" || (net.isIP(host) === 4 && host.startsWith("127."));
}

class ProviderDeniedError extends Error {
  constructor(code, message, statusCode = 403) {
    super(message);
    this.name = "ProviderDeniedError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

class ProviderRouter {
  constructor({ fetchImpl = globalThis.fetch, logger = console, gateReceiptVerifier = null } = {}) {
    this.fetchImpl = fetchImpl;
    this.logger = logger;
    this.gateReceiptVerifier = gateReceiptVerifier;
  }

  async invoke({ provider, message, modelId, maxTokens, authorization }) {
    if (!["local", "openai", "anthropic", "xai"].includes(provider)) {
      throw new ProviderDeniedError("PROVIDER_NOT_ALLOWED", "Provider must be explicitly selected from the configured provider allowlist.", 400);
    }

    if (provider !== "local") {
      if (typeof this.gateReceiptVerifier !== "function") {
        throw new ProviderDeniedError("GATEONE_VERIFIER_UNAVAILABLE", "External provider execution denied: no cryptographic GateOne receipt verifier is configured.");
      }
      let verified = false;
      try { verified = await this.gateReceiptVerifier(authorization, { provider, modelId }); } catch { verified = false; }
      if (verified !== true) {
        throw new ProviderDeniedError("GATEONE_RECEIPT_INVALID", "External provider execution denied: task-bound GateOne receipt verification failed.");
      }
      throw new ProviderDeniedError("PROVIDER_ADAPTER_UNAVAILABLE", "External provider execution denied: no production provider adapter and credential binding is configured.", 503);
    }

    const endpoint = process.env.DEVASSIST_LOCAL_PROVIDER_URL;
    const configuredModel = modelId || process.env.DEVASSIST_LOCAL_MODEL;
    if (!endpoint || !isLoopbackUrl(endpoint)) {
      throw new ProviderDeniedError("LOCAL_PROVIDER_NOT_CONFIGURED", "Local provider denied: configure an explicit loopback DEVASSIST_LOCAL_PROVIDER_URL.", 503);
    }
    if (!configuredModel) {
      throw new ProviderDeniedError("LOCAL_MODEL_NOT_SELECTED", "Local provider denied: explicitly select a configured model.", 400);
    }
    if (typeof this.fetchImpl !== "function") {
      throw new ProviderDeniedError("FETCH_UNAVAILABLE", "Local provider denied: fetch is unavailable in this runtime.", 503);
    }

    const response = await this.fetchImpl(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: configuredModel, messages: [{ role: "user", content: message }], max_tokens: maxTokens }),
      signal: AbortSignal.timeout(Number(process.env.DEVASSIST_LOCAL_TIMEOUT_MS || 30000)),
    });
    if (!response.ok) {
      throw new ProviderDeniedError("LOCAL_PROVIDER_ERROR", `Local provider returned HTTP ${response.status}.`, 502);
    }
    const payload = await response.json();
    const output = payload?.choices?.[0]?.message?.content;
    if (typeof output !== "string" || !output.trim()) {
      throw new ProviderDeniedError("LOCAL_PROVIDER_INVALID_RESPONSE", "Local provider returned no valid assistant message.", 502);
    }
    return { message: output, provider: "local", model: payload.model || configuredModel, execution: "local-loopback" };
  }
}

function createProviderRouter(options) {
  return new ProviderRouter(options);
}

module.exports = { ProviderDeniedError, ProviderRouter, createProviderRouter, isLoopbackUrl };
