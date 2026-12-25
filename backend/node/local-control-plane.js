const crypto = require("crypto")
const fs = require("fs")
const path = require("path")
const { SafetyGovernor } = require("./safety-governor")

const MAX_TEXT_LENGTH = 10000
const REMOTE_URL_PATTERN = /\bhttps?:\/\/(?!127\.0\.0\.1(?::\d+)?(?:\/|$)|localhost(?::\d+)?(?:\/|$))[^\s]+/i

class LocalCircuit {
  constructor({ failureThreshold = 3, cooldownMs = 10000 } = {}) { this.failureThreshold = failureThreshold; this.cooldownMs = cooldownMs; this.failures = 0; this.openedAt = 0 }
  get state() { if (this.openedAt && Date.now() - this.openedAt < this.cooldownMs) return "open"; if (this.openedAt) return "half-open"; return "closed" }
  async run(operation) {
    if (this.state === "open") { const error = new Error("Local execution circuit is open"); error.code = "LOCAL_CIRCUIT_OPEN"; throw error }
    try { const result = await operation(); this.failures = 0; this.openedAt = 0; return result } catch (error) { this.failures += 1; if (this.failures >= this.failureThreshold) this.openedAt = Date.now(); throw error }
  }
}

function hash(text) { return crypto.createHash("sha3-512").update(text, "utf8").digest("hex") }
function evidenceFile() { return process.env.DEVASSIST_EVIDENCE_PATH || path.join(__dirname, ".devassist-evidence.jsonl") }
function recordEvidence(event) { const target = evidenceFile(); fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 }); fs.appendFileSync(target, `${JSON.stringify(event)}\n`, { encoding: "utf8", mode: 0o600 }); return { recorded: true, network_accessed: event.network_accessed === true, external_network_accessed: event.external_network_accessed === true, network_scope: event.network_scope || "none" } }
function validateRequest(body) { if (!body || typeof body !== "object" || Array.isArray(body)) return "Request body must be a JSON object"; if (typeof body.text !== "string" || !body.text.trim()) return "text must be a non-empty string"; if (body.text.length > MAX_TEXT_LENGTH) return `text must not exceed ${MAX_TEXT_LENGTH} characters`; if (REMOTE_URL_PATTERN.test(body.text)) return "remote URLs are blocked by the loopback transport policy"; return null }

function createCheckpoint(requestId) { return `checkpoint-${requestId}` }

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

    let inferenceCompleted = false
    let evidenceRecorded = false
    try {
      const response = await circuit.run(async () => {
        const output = await executeInference({
          text,
          modelId: stateStore.selectedModel.id,
          maxTokens: stateStore.state.maxTokens,
          auditContext: req.auditContext,
        })
        if (typeof output !== "string" || !output.trim()) {
          const error = new Error("Inference provider returned no usable text")
          error.code = "INVALID_INFERENCE_RESULT"
          error.statusCode = 502
          throw error
        }
        inferenceCompleted = true
        stateStore.recordUsage()
        const outputHash = hash(output)
        const timestamp = new Date().toISOString()
        const evidence = recordEvidence({
          request_id: requestId,
          type: "local_inference_completed",
          input_hash: hash(text),
          output_hash: outputHash,
          timestamp,
          execution_performed: true,
          network_accessed: true,
          external_network_accessed: false,
          network_scope: "loopback",
        })
        evidenceRecorded = true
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
            primary: stateStore.selectedModel.id,
            model_status: "inference_completed",
            network_accessed: true,
            external_network_accessed: false,
            network_scope: "loopback",
          },
          circuit: { state: circuit.state },
          authorization,
          safety,
          verdict: {
            action: "unattested",
            algorithm: "none",
            signature_status: "not_implemented",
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
        "INFERENCE_PROVIDER_NOT_CONFIGURED",
        "INVALID_PROVIDER_URL",
        "NON_LOCAL_PROVIDER_BLOCKED",
        "INVALID_PROVIDER_TIMEOUT",
        "FETCH_UNAVAILABLE",
        "LOCAL_INFERENCE_NOT_CONFIGURED",
      ])
      const networkAccessed = !noNetworkCodes.has(error.code)
      const statusCode = error.statusCode === 503 ? 503 : 502
      logger.warn("Local Shortcut inference unavailable", { requestId, code: error.code || "INFERENCE_ERROR" })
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
  }
}

module.exports = { MAX_TEXT_LENGTH, LocalCircuit, authorizationEvidence, createShortcutRoute, validateRequest }
