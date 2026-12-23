const crypto = require("crypto")
const fs = require("fs")
const path = require("path")
const { SafetyGovernor } = require("./safety-governor")

const MAX_TEXT_LENGTH = 10000
const REMOTE_URL_PATTERN = /\bhttps?:\/\/(?!127\.0\.0\.1(?::\d+)?(?:\/|$)|localhost(?::\d+)?(?:\/|$))[^\s]+/i
const ACTOR_TYPES = new Set(["owner", "delegated", "model", "tool", "plugin"])
const HIGH_RISK = new Set(["high", "critical"])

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

function authorizationDecision({ requestId, actorType, capability, riskLevel, confirmation, override, scopeMatch, evidenceEmitter = recordEvidence }) {
  const actor = ACTOR_TYPES.has(actorType) ? actorType : "unknown"
  let decision = actor === "owner" ? "OWNER_AUTHORIZED" : actor === "delegated" ? "DELEGATED_AUTHORIZED" : "ACCESS_DENIED"
  let reason = actor === "unknown" ? "unknown_actor" : "capability_allowed"
  let uiState = decision === "ACCESS_DENIED" ? "AccessDENIED" : "Authorization"
  let checkpointId = null
  let overrideScope = null
  let overrideLifetime = null
  const highRisk = HIGH_RISK.has(riskLevel)

  if (actor === "model" || actor === "tool" || actor === "plugin") {
    decision = "ACCESS_DENIED"; reason = "delegated_actor_cannot_authorize"; uiState = "AccessDENIED"
  } else if (actor === "unknown") {
    decision = "ACCESS_DENIED"; reason = "unknown_actor"; uiState = "AccessDENIED"
  } else if (!scopeMatch) {
    decision = "ACCESS_DENIED"; reason = "capability_scope_violation"; uiState = "AccessDENIED"
  } else if (highRisk && !confirmation) {
    decision = "CONFIRMATION_REQUIRED"; reason = "owner_confirmation_required"; uiState = "AccessDENIED"; checkpointId = createCheckpoint(requestId)
  } else if (actor === "owner" && highRisk && confirmation && override) {
    decision = "OWNER_OVERRIDE"; reason = "owner_confirmed_override"; uiState = "Authorization"; checkpointId = createCheckpoint(requestId); overrideScope = "single_action"; overrideLifetime = "transaction_end"
  } else if (actor === "delegated" && highRisk) {
    decision = "ACCESS_DENIED"; reason = "owner_confirmation_required"; uiState = "AccessDENIED"; checkpointId = createCheckpoint(requestId)
  }

  const evidenceEventId = `evidence-${crypto.randomUUID()}`
  const authorization = { request_id: requestId, requested_action: capability, decision, reason, ui_state: uiState, actor_type: actor, confirmation: confirmation === true, checkpoint_id: checkpointId, override: decision === "OWNER_OVERRIDE", override_scope: overrideScope, override_lifetime: overrideLifetime, policy_modified: false, user_alert: decision !== "OWNER_AUTHORIZED" && decision !== "DELEGATED_AUTHORIZED", options: decision === "CONFIRMATION_REQUIRED" ? ["approve", "review_checkpoint", "cancel"] : decision === "ACCESS_DENIED" ? ["request_owner_approval", "more_details", "cancel"] : ["continue"], evidence_event_id: evidenceEventId, evidence_status: "UNSIGNED_LOCAL_JSONL", network_accessed: false, verdict: { algorithm: "none", signature_status: "not_implemented" } }
  evidenceEmitter({ request_id: requestId, type: "authorization_decision", authorization, timestamp: new Date().toISOString(), network_accessed: false })
  return authorization
}

function createShortcutRoute({ executeInference, stateStore, logger, auditRuntime = null, circuit = new LocalCircuit(), governor = new SafetyGovernor() }) {
  return async (req, res) => {
    const validationError = validateRequest(req.body)
    if (validationError) return res.status(400).json({ error: "Validation failed", message: validationError, network_accessed: false, audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null })

    const requestId = crypto.randomUUID()
    const text = req.body.text.trim()
    const identity = req.sovereigntyIdentity
    const actorType = identity?.actorType || "unknown"
    const capability = req.body.capability || "speak_response"
    const riskLevel = governor.capabilities[capability]?.risk || "critical"
    const confirmation = identity?.confirmation === true
    const override = identity?.override === true
    const scopeMatch = Array.isArray(identity?.capabilities) && identity.capabilities.includes(capability)
    const authorization = authorizationDecision({ requestId, actorType, capability, riskLevel, confirmation, override, scopeMatch })
    const safety = governor.evaluate({ capability, consent: confirmation, scopeMatch, circuitState: circuit.state, text })
    if (auditRuntime) {
      try { auditRuntime.recordAuthorization(req.auditContext, authorization, safety) }
      catch (error) { logger.error("SCAR authorization append failed", { requestId, code: error.code || "SCAR_WRITE_FAILED" }) }
    }

    if (authorization.decision === "ACCESS_DENIED" || authorization.decision === "CONFIRMATION_REQUIRED") {
      return res.status(authorization.decision === "CONFIRMATION_REQUIRED" ? 409 : 403).json({
        request_id: requestId,
        status: authorization.decision === "CONFIRMATION_REQUIRED" ? "confirmation_required" : "blocked",
        code: identity ? "AUTHORIZATION_DENIED" : "OWNER_IDENTITY_UNVERIFIED",
        authorization,
        safety,
        user_alert: true,
        execution_performed: false,
        network_accessed: false,
        audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null,
      })
    }
    if (safety.decision !== "allow") {
      return res.status(403).json({ request_id: requestId, status: "blocked", authorization, safety, user_alert: true, execution_performed: false, network_accessed: false, audit: req.auditContext ? { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence } : null })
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
          audit: { session_ref: req.auditContext?.session_ref, turn_ref: req.auditContext?.turn_ref, turn_sequence: req.auditContext?.turn_sequence, ulpa_status: req.auditContext?.ulpa_status || "NO_PROVIDER_INVOCATION" },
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
        execution_performed: inferenceCompleted,
        evidence_recorded: evidenceRecorded,
        network_accessed: networkAccessed,
        external_network_accessed: false,
        network_scope: networkAccessed ? "loopback" : "none",
        circuit: { state: circuit.state },
        authorization,
        safety,
        verdict: { action: "unattested", algorithm: "none", signature_status: "not_implemented" },
        audit: { session_ref: req.auditContext?.session_ref, turn_ref: req.auditContext?.turn_ref, turn_sequence: req.auditContext?.turn_sequence, ulpa_status: req.auditContext?.ulpa_status || "NO_PROVIDER_INVOCATION" },
      })
    }
  }
}

module.exports = { MAX_TEXT_LENGTH, LocalCircuit, authorizationDecision, createShortcutRoute, validateRequest }
