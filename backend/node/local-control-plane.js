"use strict";

const crypto = require("node:crypto");

const MAX_TEXT_LENGTH = 10_000;
const EXECUTABLE_CAPABILITIES = new Set(["ai.inference", "speak_response"]);
const NO_NETWORK_FAILURES = new Set([
  "INFERENCE_PROVIDER_NOT_CONFIGURED",
  "INVALID_PROVIDER_URL",
  "NON_LOCAL_PROVIDER_BLOCKED",
  "INVALID_PROVIDER_TIMEOUT",
  "FETCH_UNAVAILABLE",
  "LOCAL_INFERENCE_NOT_CONFIGURED",
  "SCAR_WRITE_FAILED",
  "ULPA_WRITE_FAILED",
  "RUNTIME_MODE_NOT_BOUND",
  "PIPELINE_ID_REQUIRED",
  "PIPELINE_UNKNOWN",
  "PIPELINE_NOT_CONFIGURED",
  "PARALLEL_CAPACITY_EXHAUSTED",
  "PARALLEL_AUTHORIZATION_REQUIRED",
  "PARALLEL_TASK_BINDING_REQUIRED",
]);

class LocalCircuit {
  constructor({ failureThreshold = 3, cooldownMs = 10_000 } = {}) {
    if (!Number.isSafeInteger(failureThreshold) || failureThreshold < 1) {
      throw new TypeError("failureThreshold must be a positive safe integer");
    }
    if (!Number.isSafeInteger(cooldownMs) || cooldownMs < 1) {
      throw new TypeError("cooldownMs must be a positive safe integer");
    }
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.failures = 0;
    this.openedAt = 0;
  }

  get state() {
    if (this.openedAt && Date.now() - this.openedAt < this.cooldownMs) return "open";
    if (this.openedAt) return "half-open";
    return "closed";
  }

  async run(operation) {
    if (this.state === "open") {
      const error = new Error("Local inference circuit is open");
      error.code = "LOCAL_CIRCUIT_OPEN";
      error.statusCode = 503;
      error.executionPerformed = false;
      throw error;
    }
    try {
      const result = await operation();
      this.failures = 0;
      this.openedAt = 0;
      return result;
    } catch (error) {
      if (error.executionPerformed === true) {
        this.failures += 1;
        if (this.failures >= this.failureThreshold) this.openedAt = Date.now();
      }
      throw error;
    }
  }
}

function validateRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return "Request body must be a JSON object";
  }
  if (typeof body.text !== "string" || !body.text.trim()) {
    return "text must be a non-empty string";
  }
  if (body.text.length > MAX_TEXT_LENGTH) {
    return `text must not exceed ${MAX_TEXT_LENGTH} characters`;
  }
  return null;
}

function authorizationView(claims) {
  return {
    authority: "GateOne",
    decision: claims.decision,
    authorization_id: claims.authorization_id,
    task_id: claims.task_id,
    task_digest: claims.task_digest,
    identity_id: claims.identity_id,
    capability_id: claims.capability,
    scopes: claims.scopes,
    hash_algorithm: claims.hash_algorithm,
    signature_algorithm: claims.signature_algorithm,
    signature_verified: claims.signature_verified === true,
    expires_at_utc: claims.expires_at_utc,
  };
}

function auditView(context) {
  return {
    session_ref: context?.session_ref || null,
    turn_ref: context?.turn_ref || null,
    turn_sequence: context?.turn_sequence ?? null,
    authorization_event_hash: context?.authorization_event_hash || null,
    invocation_ref: context?.invocation_ref || null,
    invocation_start_status: context?.invocation_start_status || "NOT_APPLICABLE",
    ulpa_status: context?.ulpa_status || "NO_PROVIDER_INVOCATION",
  };
}

function createShortcutRoute({
  executeInference,
  stateStore,
  logger,
  circuit = new LocalCircuit(),
} = {}) {
  return async (req, res) => {
    const validationError = validateRequest(req.body);
    if (validationError) {
      return res.status(400).json({
        error: "Validation failed",
        message: validationError,
        execution_performed: false,
        network_accessed: false,
        audit: auditView(req.auditContext),
      });
    }

    const claims = req.parallelAuthorization;
    if (
      !claims ||
      claims.signature_verified !== true ||
      claims.decision !== "ALLOW" ||
      !EXECUTABLE_CAPABILITIES.has(req.parallelCapability)
    ) {
      return res.status(403).json({
        error: "GateOne authorization is required for this inference capability",
        code: "GATEONE_AUTHORIZATION_REQUIRED",
        execution_performed: false,
        network_accessed: false,
        audit: auditView(req.auditContext),
      });
    }

    if (typeof executeInference !== "function") {
      return res.status(503).json({
        error: "Local inference executor is not configured",
        code: "LOCAL_INFERENCE_NOT_CONFIGURED",
        execution_performed: false,
        network_accessed: false,
        audit: auditView(req.auditContext),
      });
    }

    const requestId = crypto.randomUUID();
    const authorization = authorizationView(claims);
    let executionCompleted = false;

    try {
      const output = await circuit.run(async () => {
        const result = await executeInference({
          text: req.body.text.trim(),
          modelId: stateStore.selectedModel.id,
          maxTokens: stateStore.state.maxTokens,
          auditContext: req.auditContext,
        });
        if (typeof result !== "string" || !result.trim()) {
          const error = new Error("Inference provider returned no usable text");
          error.code = "INVALID_INFERENCE_RESULT";
          error.statusCode = 502;
          error.executionPerformed = true;
          throw error;
        }
        executionCompleted = true;
        stateStore.recordUsage();
        return result;
      });

      return res.json({
        request_id: requestId,
        status: "completed",
        execution_performed: true,
        network_accessed: true,
        external_network_accessed: false,
        network_scope: "loopback",
        final_output: output,
        routing: {
          mode: "offline",
          primary: stateStore.selectedModel.id,
          model_status: "inference_completed",
          network_accessed: true,
          external_network_accessed: false,
          network_scope: "loopback",
        },
        circuit: { state: circuit.state },
        authorization,
        audit: auditView(req.auditContext),
      });
    } catch (error) {
      const networkAccessed = error.executionPerformed === true;
      const statusCode = [400, 401, 403, 429, 503].includes(error.statusCode) ? error.statusCode : 502;
      logger?.warn?.("Local Shortcut inference unavailable", {
        requestId,
        code: error.code || "INFERENCE_ERROR",
      });
      return res.status(statusCode).json({
        request_id: requestId,
        status: "unavailable",
        code: error.code || "INFERENCE_ERROR",
        execution_performed: executionCompleted || error.executionPerformed === true,
        network_accessed: networkAccessed,
        external_network_accessed: false,
        network_scope: networkAccessed ? "loopback" : "none",
        circuit: { state: circuit.state },
        authorization,
        audit: auditView(req.auditContext),
      });
    }
  };
}

module.exports = {
  MAX_TEXT_LENGTH,
  EXECUTABLE_CAPABILITIES,
  LocalCircuit,
  authorizationView,
  createShortcutRoute,
  validateRequest,
};
