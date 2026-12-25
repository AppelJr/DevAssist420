"use strict";

const MAX_TEXT_LENGTH = 10000
const REMOTE_URL_PATTERN = /\bhttps?:\/\/(?!127\.0\.0\.1(?::\d+)?(?:\/|$)|localhost(?::\d+)?(?:\/|$))[^\s]+/i

class LocalCircuit {
  constructor({ failureThreshold = 3, cooldownMs = 10000 } = {}) {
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
      const error = new Error("Local execution circuit is open");
      error.code = "LOCAL_CIRCUIT_OPEN";
      throw error;
    }
    try {
      const result = await operation();
      this.failures = 0;
      this.openedAt = 0;
      return result;
    } catch (error) {
      this.failures += 1;
      if (this.failures >= this.failureThreshold) this.openedAt = Date.now();
      throw error;
    }
  }
}

function evidenceFile() {
  return process.env.DEVASSIST_EVIDENCE_PATH ||
    path.join(os.homedir(), ".local", "state", "devassist420", "evidence.jsonl");
}

function authorizationEvidence(claims, requestId, capability) {
  return {
    request_id: requestId,
    requested_action: capability,
    decision: "GATEONE_RECEIPT_VERIFIED",
    reason: "task_bound_gateone_receipt_verified",
    authorization_id: claims.authorization_id,
    task_id: claims.task_id,
    task_digest: claims.task_digest,
    identity_id: claims.identity_id,
    capability_id: claims.capability,
    scopes: claims.scopes,
    signature_verified: true,
    evidence_status: "VERIFIED_BY_GATEONE",
    network_accessed: false,
  }
}

function createShortcutRoute({ executeInference, stateStore, logger, circuit = new LocalCircuit(), governor = new SafetyGovernor() }) {
  return async (req, res) => {
    const validationError = validateRequest(req.body)
    if (validationError) return res.status(400).json({ error: "Validation failed", message: validationError, network_accessed: false, audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null })

    const claims = req.parallelAuthorization
    if (!claims || claims.signature_verified !== true) {
      return res.status(403).json({
        request_id: crypto.randomUUID(),
        status: "blocked",
        code: "GATEONE_AUTHORIZATION_REQUIRED",
        execution_performed: false,
        network_accessed: false,
      })
    }

    const requestId = crypto.randomUUID()
    const text = req.body.text.trim()
    const capability = req.parallelCapability || req.body.capability
    const confirmation = req.body.confirmation === true
    const scopeMatch = Array.isArray(claims.scopes) && claims.scopes.includes(req.parallelScope)
    const authorization = authorizationEvidence(claims, requestId, capability)
    const safety = governor.evaluate({ capability, consent: confirmation, scopeMatch, circuitState: circuit.state, text })

    if (safety.decision !== "allow") {
      return res.status(403).json({
        request_id: requestId,
        status: "blocked",
        code: "SAFETY_GATE_DENIED",
        authorization,
        safety,
        user_alert: true,
        execution_performed: false,
        network_accessed: false,
        audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null,
      })
    }
    if (capability !== "speak_response") {
      return res.status(503).json({
        request_id: requestId,
        status: "unavailable",
        code: "CAPABILITY_EXECUTOR_NOT_CONFIGURED",
        capability,
        execution_performed: false,
        network_accessed: false,
        external_network_accessed: false,
        authorization,
        safety,
        audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null,
      })
    }
    if (typeof executeInference !== "function") {
      return res.status(503).json({ request_id: requestId, status: "unavailable", code: "LOCAL_INFERENCE_NOT_CONFIGURED", execution_performed: false, network_accessed: false, external_network_accessed: false, authorization, safety, audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null })
    }

    let inferenceCompleted = false;
    let evidenceRecorded = false;
    try {
      const response = await circuit.run(async () => {
        const output = await executeInference({
          text,
          modelId: stateStore.selectedModel.id,
          maxTokens: stateStore.state.maxTokens,
          auditContext: req.auditContext,
        })
        if (typeof output !== "string" || !output.trim()) {
          const error = new Error("Inference provider returned no usable text");
          error.code = "INVALID_INFERENCE_RESULT";
          error.statusCode = 502;
          throw error;
        }
        inferenceCompleted = true;
        stateStore.recordUsage();
        const outputHash = pqcProvider.hash(Buffer.from(output, "utf8"));
        const evidence = emitEvidence({
          event_id: `evidence-${crypto.randomUUID()}`,
          type: "local_inference_completed",
          request_id: requestId,
          task_id: expectedTask.task_id,
          task_digest: expectedTask.task_digest,
          capability: expectedTask.capability,
          identity_id: authorization.identity_id,
          authorization_id: authorization.authorization_id,
          provenance_sequence: authorization.provenance_sequence,
          input_hash: pqcProvider.hash(Buffer.from(text, "utf8")),
          output_hash: outputHash,
          timestamp: new Date().toISOString(),
          execution_performed: true,
          network_accessed: true,
          external_network_accessed: false,
          network_scope: "loopback",
        });
        evidenceRecorded = evidence.recorded === true && evidence.signature_status === "VERIFIED";
        if (!evidenceRecorded) throw evidenceError("Inference evidence was not sealed", "SCAR_EVIDENCE_NOT_SEALED");
        return {
          request_id: requestId,
          status: "completed",
          execution_performed: true,
          evidence_recorded: true,
          network_accessed: true,
          external_network_accessed: false,
          network_scope: "loopback",
          final_output: output,
          routing: {
            mode: "offline",
            primary: modelId,
            model_status: "inference_completed",
            network_accessed: true,
            external_network_accessed: false,
            network_scope: "loopback",
          },
          circuit: { state: circuit.state },
          authorization,
          safety,
          verdict: {
            action: "GATEONE_AUTHORIZED",
            algorithm: SIGNATURE_ALGORITHM,
            signature_status: "VERIFIED",
            final_output_hash: outputHash,
          },
          evidence,
          audit: {
            session_ref: req.auditContext?.session_ref,
            turn_ref: req.auditContext?.turn_ref,
            turn_sequence: req.auditContext?.turn_sequence,
            authorization_event_hash: req.auditContext?.authorization_event_hash || null,
            ulpa_status: req.auditContext?.ulpa_status || "NO_PROVIDER_INVOCATION",
          },
        }
      })
      return res.json(response)
    } catch (error) {
      const noNetworkCodes = new Set([
        "INFERENCE_PROVIDER_NOT_CONFIGURED", "INVALID_PROVIDER_URL",
        "NON_LOCAL_PROVIDER_BLOCKED", "INVALID_PROVIDER_TIMEOUT",
        "FETCH_UNAVAILABLE", "LOCAL_INFERENCE_NOT_CONFIGURED",
      ]);
      const networkAccessed = !noNetworkCodes.has(error.code);
      const statusCode = error.statusCode === 503 ? 503 : 502;
      logger.warn("Local Shortcut inference unavailable", { requestId, code: error.code || "INFERENCE_ERROR" });
      return res.status(statusCode).json({
        request_id: requestId,
        status: "unavailable",
        code: error.code || "INFERENCE_ERROR",
        execution_performed: inferenceCompleted || error.executionPerformed === true,
        evidence_recorded: evidenceRecorded,
        network_accessed: networkAccessed,
        external_network_accessed: false,
        network_scope: networkAccessed ? "loopback" : "none",
        circuit: { state: circuit.state },
        authorization,
        safety,
        verdict: { action: "unattested", algorithm: "none", signature_status: "not_implemented" },
        audit: {
          session_ref: req.auditContext?.session_ref,
          turn_ref: req.auditContext?.turn_ref,
          turn_sequence: req.auditContext?.turn_sequence,
          authorization_event_hash: req.auditContext?.authorization_event_hash || null,
          ulpa_status: req.auditContext?.ulpa_status || "NO_PROVIDER_INVOCATION",
        },
      })
    }
  };
}

module.exports = { MAX_TEXT_LENGTH, LocalCircuit, authorizationEvidence, createShortcutRoute, validateRequest }
