const crypto = require("crypto")
const express = require("express")
const cors = require("cors")
const helmet = require("helmet")
const rateLimit = require("express-rate-limit")
const { body, validationResult } = require("express-validator")
const winston = require("winston")
const { LocalStateStore } = require("./state-store")
const { createShortcutRoute } = require("./local-control-plane")
const { createInferenceProvider } = require("./inference-provider")
const { AuditRuntime } = require("./audit-runtime")
const { createGateOneReceiptVerifier } = require("./gateone-receipt-verifier")
const { requireParallelGateAuthorization } = require("./parallel-gate-middleware")

const app = express()
const HOST = process.env.HOST || "127.0.0.1"
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"])
const containerBindAllowed = process.env.ALLOW_CONTAINER_BIND === "true"
if (!LOOPBACK_HOSTS.has(HOST) && !(HOST === "0.0.0.0" && containerBindAllowed)) {
  throw new Error("DevAssist420 API may bind to 0.0.0.0 only inside an explicitly enabled container")
}
const PORT = Number(process.env.PORT || process.env.BRIDGE_PORT) || 9897
const stateStore = new LocalStateStore()
const infer = createInferenceProvider()
const auditRuntime = new AuditRuntime()

app.use((req, res, next) => {
  req.auditContext = auditRuntime.beginTurn(req, res)
  res.setHeader("X-SCAR-Start-Status", req.auditContext.scar_start ? "RECORDED" : "WRITE_FAILED")
  res.on("finish", () => {
    const result = auditRuntime.completeTurn(req.auditContext, req, res)
    if (!result || result.recorded === false) {
      console.error("SCAR turn completion append failed", { requestId: req.auditContext.request_id })
    }
  })
  next()
})

async function auditedInfer(auditContext, options) {
  const provider = "local-inference-adapter"
  const model = options.modelId || stateStore.selectedModel.id
  const invocationRef = crypto.randomUUID()
  const laneLease = auditRuntime.acquireParallelLane(auditContext, { invocationRef, provider, model })
  let output
  let failure = null
  let executionPerformed = false

  try {
    try {
      if (typeof infer.preflight === "function") infer.preflight()
      auditRuntime.beginInvocation(auditContext, { invocationRef, provider, model })
      if (auditContext) auditContext.invocation_start_status = "RECORDED"
    } catch (auditError) {
      if (auditContext) auditContext.invocation_start_status = "WRITE_FAILED"
      const error = new Error("SCAR invocation-start append failed")
      error.code = "SCAR_WRITE_FAILED"
      error.statusCode = 503
      error.executionPerformed = false
      throw error
    }

    let providerFailure = null
    try {
      output = await infer(options)
      executionPerformed = true
    } catch (error) {
      providerFailure = error
      executionPerformed = true
    }

    try {
      const recorded = auditRuntime.recordInvocation({
        context: auditContext,
        invocationRef,
        provider,
        model,
        status: providerFailure ? "FAIL" : "PASS",
      })
      if (auditContext) {
        auditContext.ulpa_status = "RECORDED_UNVERIFIABLE"
        auditContext.invocation_ref = recorded.ulpa.invocation_ref
      }
    } catch (auditError) {
      if (auditContext) auditContext.ulpa_status = "WRITE_FAILED"
      const error = new Error("ULPA/SCAR invocation evidence append failed")
      error.code = "ULPA_WRITE_FAILED"
      error.statusCode = 503
      error.executionPerformed = executionPerformed
      throw error
    }

    if (providerFailure) {
      providerFailure.executionPerformed = true
      throw providerFailure
    }
  } catch (error) {
    failure = error
  }

  let releaseFailure = null
  try {
    laneLease.release()
  } catch (error) {
    releaseFailure = error
  }
  if (releaseFailure) {
    releaseFailure.code = releaseFailure.code || "PARALLEL_LANE_RELEASE_EVIDENCE_FAILED"
    releaseFailure.statusCode = 503
    releaseFailure.executionPerformed = executionPerformed
    throw releaseFailure
  }
  if (failure) throw failure
  return output
}

const rateLimitWindowMs = 15 * 60 * 1000
const rateLimitMax = Number(process.env.DEVASSIST_RATE_LIMIT_MAX || 100)

app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'"], imgSrc: ["'self'", "data:", "https:"] } } }))
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "http://127.0.0.1:9898,http://localhost:9898").split(",").map((origin) => origin.trim()).filter(Boolean)
app.use(cors({ origin: (origin, callback) => callback(null, !origin || allowedOrigins.includes(origin)), credentials: true, optionsSuccessStatus: 200 }))
app.use("/api/", rateLimit({ windowMs: rateLimitWindowMs, max: rateLimitMax, standardHeaders: true, legacyHeaders: false, handler: (req, res) => { stateStore.recordUsage({ rateLimited: true }); res.status(429).json({ error: "Rate limit exceeded", retryAfterSeconds: Math.ceil(rateLimitWindowMs / 1000) }) } }))
app.use(express.json({ limit: "10mb" }))
app.use(express.urlencoded({ extended: true, limit: "10mb" }))

// GateOne remains the sole authorization issuer. DevAssist consumes its
// short-lived ML-DSA-87 receipt through GateOne's existing local verifier CLI.
app.locals.verifyGateOneReceipt = createGateOneReceiptVerifier()
app.locals.recordGateOneDenial = (req, denial) => auditRuntime.recordDenial(req.auditContext, {
  ...denial,
  request_path: req.path,
  claimed_identity_id: req.body?.task_envelope?.actor || null,
  task_id: req.body?.task_id || null,
  task_digest: req.body?.task_digest || null,
  capability_id: req.body?.capability_id || null,
  pipeline_id: req.body?.task_payload?.input?.pipeline_id || null,
})
const protectedExecutionPaths = ["/api/v1/chat", "/api/chat", "/api/v1/shortcut/route"]
const protectedPostPaths = [
  "/api/v1/models/active", "/api/models/active",
  "/api/v1/runtime/mode", "/api/runtime/mode",
  "/api/v1/runtime/max-tokens", "/api/runtime/max-tokens",
  "/api/v1/memory", "/api/memory",
]
const protectedDeletePaths = ["/api/v1/memory/:id", "/api/memory/:id"]

function requireScarTurnEvidence(req, res, next) {
  if (!req.auditContext?.scar_start || typeof req.auditContext.scar_start.entry_hash !== "string") {
    return res.status(503).json({
      error: "SCAR turn evidence unavailable",
      code: "SCAR_START_FAILED",
      execution_performed: false,
      network_accessed: false,
    })
  }
  return next()
}

function recordGateOneReceiptEvidence(req, res, next) {
  try {
    const claims = req.parallelAuthorization
    const entry = auditRuntime.recordAuthorization(req.auditContext, {
      ...claims,
      capability_id: req.parallelCapabilityId,
      pipeline_id: req.parallelTaskPayload?.input?.pipeline_id || null,
      capability: req.parallelCapability,
      requested_action: req.parallelCapability,
    }, { decision: "NOT_EVALUATED" })
    if (!entry || typeof entry.entry_hash !== "string") {
      throw new Error("GateOne receipt evidence append returned no chain hash")
    }
    req.auditContext.authorization_event_hash = entry.entry_hash
    return next()
  } catch (error) {
    console.error("SCAR GateOne receipt evidence append failed", {
      code: error.code || "SCAR_AUTHORIZATION_EVIDENCE_FAILED",
    })
    return res.status(error.statusCode || 503).json({
      error: "Authorization evidence could not be recorded",
      code: error.code || "SCAR_AUTHORIZATION_EVIDENCE_FAILED",
      execution_performed: false,
      network_accessed: false,
    })
  }
}

const gateOneExecutionChain = [
  requireScarTurnEvidence,
  requireParallelGateAuthorization,
  recordGateOneReceiptEvidence,
]
app.use(protectedExecutionPaths, ...gateOneExecutionChain)
app.post(protectedPostPaths, ...gateOneExecutionChain)
app.delete(protectedDeletePaths, ...gateOneExecutionChain)

const logger = winston.createLogger({ level: "info", format: winston.format.combine(winston.format.timestamp(), winston.format.errors({ stack: true }), winston.format.json()), defaultMeta: { service: "devassist-api" }, transports: [new winston.transports.File({ filename: "error.log", level: "error" }), new winston.transports.File({ filename: "combined.log" })] })
if (process.env.NODE_ENV !== "production") logger.add(new winston.transports.Console({ format: winston.format.simple() }))

const validateChatInput = [body().custom((value) => { const message = value?.message; const messages = value?.messages; const validMessage = typeof message === "string" && message.trim().length > 0 && message.length <= 1000; const validMessages = Array.isArray(messages) && messages.length > 0 && messages.length <= 32 && messages.every((entry) => entry && ["system", "user", "assistant"].includes(entry.role) && typeof entry.content === "string" && entry.content.trim().length > 0 && entry.content.length <= 10000) && messages.some((entry) => entry.role === "user"); if (!validMessage && !validMessages) throw new Error("Provide message or a bounded messages array containing a user message"); if (value?.stream !== undefined && value.stream !== false) throw new Error("Streaming is not supported"); if (value?.context !== undefined && (!value.context || typeof value.context !== "object" || Array.isArray(value.context) || Buffer.byteLength(JSON.stringify(value.context)) > 65536)) throw new Error("context must be an object no larger than 64 KiB"); return true }), body("deviceId").optional().isUUID(), body("timestamp").optional().isNumeric(), body("maxTokens").optional().isInt({ min: 1, max: 8192 }), body("max_tokens").optional().isInt({ min: 1, max: 8192 }), body("modelId").optional().isString().trim().isLength({ min: 1, max: 120 }), body("runtimeMode").optional().isIn(["offline", "hybrid", "online"])]
function handleHealthCheck(req, res) { res.json({ status: "healthy", timestamp: new Date().toISOString(), version: "4.2.0", localOnly: LOOPBACK_HOSTS.has(HOST) || (HOST === "0.0.0.0" && containerBindAllowed) }) }
function handleSecurityReport(req, res) { res.json(stateStore.getSecurityReport()) }
function handleModels(req, res) { res.json({ active: stateStore.selectedModel, models: stateStore.supportedModels }) }
function handleModelSelection(req, res) { try { res.json({ active: stateStore.selectModel(req.body.modelId) }) } catch (error) { res.status(400).json({ error: error.message }) } }
function handleRuntimeMode(req, res) { try { res.json({ runtimeMode: stateStore.setRuntimeMode(req.body.runtimeMode) }) } catch (error) { res.status(400).json({ error: error.message }) } }
function handleMaxTokens(req, res) { try { res.json({ maxTokens: stateStore.setMaxTokens(req.body.maxTokens) }) } catch (error) { res.status(400).json({ error: error.message }) } }
function handleMemoryList(req, res) { res.json({ memory: stateStore.listMemory() }) }
function handleMemoryCreate(req, res) {
  try {
    const memory = stateStore.addMemory({
      content: req.body.content,
      kind: req.body.kind || "text",
      author: req.parallelAuthorization.identity_id,
    });
    return res.status(201).json({ memory, authorization: req.parallelAuthorization });
  } catch (error) {
    return res.status(error.statusCode || 400).json({ error: error.message, code: error.code });
  }
}
function handleMemoryDelete(req, res) {
  try {
    stateStore.deleteMemory(req.params.id, {
      confirmDelete: req.header("X-DevAssist-Confirm-Delete") === "true",
      authorization: req.parallelAuthorization,
    });
    return res.status(204).end();
  } catch (error) {
    return res.status(error.statusCode || 400).json({ error: error.message, code: error.code });
  }
}
async function handleChat(req, res) {
  const errors = validationResult(req)
  if (!errors.isEmpty()) {
    return res.status(400).json({ error: "Validation failed", details: errors.array() })
  }

  const { message, messages, modelId, runtimeMode } = req.body
  const requestedMaxTokens = req.body.maxTokens ?? req.body.max_tokens
  const normalizedMessages = Array.isArray(messages)
    ? messages
    : [{ role: "user", content: message.trim() }]

  // Request overrides must never mutate persistent runtime configuration.
  const effectiveRuntimeMode = runtimeMode || stateStore.state.runtimeMode
  const boundedMaxTokens = Number(requestedMaxTokens ?? stateStore.state.maxTokens)

  try {
    if (effectiveRuntimeMode !== "offline") {
      const error = new Error("Requested runtime mode has no registered provider execution path");
      error.code = "RUNTIME_MODE_NOT_BOUND";
      error.statusCode = 503;
      error.executionPerformed = false;
      throw error;
    }
    const responseText = await auditedInfer(req.auditContext, {
      messages: normalizedMessages,
      maxTokens: boundedMaxTokens,
      modelId,
      context: req.body.context && typeof req.body.context === "object" && !Array.isArray(req.body.context)
        ? req.body.context
        : {},
    })
    stateStore.recordUsage()
    res.json({
      message: responseText,
      response: responseText,
      model: modelId || stateStore.selectedModel.id,
      runtimeMode: effectiveRuntimeMode,
      maxTokens: boundedMaxTokens,
      timestamp: Date.now(),
      network_accessed: true,
      external_network_accessed: false,
      network_scope: "loopback",
      authorization: authorizationView(req.parallelAuthorization),
      audit: { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence, authorization_event_hash: req.auditContext.authorization_event_hash || null, ulpa_status: req.auditContext.ulpa_status || "NO_PROVIDER_INVOCATION", invocation_ref: req.auditContext.invocation_ref || null, invocation_start_status: req.auditContext.invocation_start_status || "NOT_APPLICABLE" },
    })
  } catch (error) {
    const responseStatus = [400, 401, 403, 429, 503].includes(error.statusCode) ? error.statusCode : 502
    logger.warn("Chat inference unavailable", { code: error.code || "INFERENCE_ERROR" })
    const networkAccessed = error.executionPerformed === true
    res.status(responseStatus).json({
      error: "Inference unavailable",
      code: error.code || "INFERENCE_ERROR",
      retryable: true,
      network_accessed: networkAccessed,
      external_network_accessed: false,
      network_scope: networkAccessed ? "loopback" : "none",
      execution_performed: error.executionPerformed === true,
      authorization: req.parallelAuthorization ? authorizationView(req.parallelAuthorization) : null,
      audit: { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence, authorization_event_hash: req.auditContext.authorization_event_hash || null, ulpa_status: req.auditContext.ulpa_status || "NO_PROVIDER_INVOCATION", invocation_ref: req.auditContext.invocation_ref || null, invocation_start_status: req.auditContext.invocation_start_status || "NOT_APPLICABLE" },
    })
  }
}

app.get(["/api/v1/health", "/api/health"], handleHealthCheck)
app.get(["/api/v1/security/report", "/api/security/report"], handleSecurityReport)
app.get(["/api/v1/models", "/api/models"], handleModels)
app.post(["/api/v1/models/active", "/api/models/active"], handleModelSelection)
app.post(["/api/v1/runtime/mode", "/api/runtime/mode"], handleRuntimeMode)
app.post(["/api/v1/runtime/max-tokens", "/api/runtime/max-tokens"], handleMaxTokens)
app.get(["/api/v1/memory", "/api/memory"], (req, res) => res.status(405).json({ error: "Use a GateOne-authorized memory query", code: "GATEONE_AUTHORIZED_QUERY_REQUIRED" }))
app.post(["/api/v1/memory/query", "/api/memory/query"], ...gateOneExecutionChain, handleMemoryList)
app.post(["/api/v1/memory", "/api/memory"], handleMemoryCreate)
app.delete(["/api/v1/memory/:id", "/api/memory/:id"], handleMemoryDelete)
app.post(["/api/v1/chat", "/api/chat"], validateChatInput, handleChat)
app.post("/api/v1/shortcut/route", createShortcutRoute({ executeInference: ({ text, modelId, maxTokens, auditContext }) => auditedInfer(auditContext, { messages: [{ role: "user", content: text }], maxTokens, modelId, context: { source: "shortcut" } }), stateStore, logger }))
app.get("/api/audit/report", (req, res) => {
  try { res.json(auditRuntime.report()) }
  catch (error) { res.status(503).json({ status: "UNVERIFIABLE", error: error.message }) }
})
app.get("/api/audit/scar", (req, res) => {
  try { res.json({ entries: auditRuntime.scarEntries(), verification: require("./audit-runtime").verifyChain(auditRuntime.scarPath) }) }
  catch (error) { res.status(503).json({ status: "UNVERIFIABLE", error: error.message }) }
})
app.get("/api/audit/ulpa", (req, res) => {
  try { res.json({ entries: auditRuntime.ulpaEntries(), verification: require("./audit-runtime").verifyUlpaChain(auditRuntime.ulpaPath), reporting_currency: "USD" }) }
  catch (error) { res.status(503).json({ status: "UNVERIFIABLE", error: error.message }) }
})

function clearSessionCookie(res, req) {
  const secure = Boolean(req.secure || req.headers?.["x-forwarded-proto"] === "https")
  res.setHeader("Set-Cookie", `sovereignty_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure ? "; Secure" : ""}`)
}

app.post("/api/v1/session/signout", (req, res) => {
  try {
    const result = auditRuntime.signOut(req.auditContext)
    clearSessionCookie(res, req)
    if (!result.signed_out) {
      return res.status(401).json({
        status: "NOT_SIGNED_IN",
        code: "SESSION_NOT_ACTIVE",
        session_ref: result.session_ref,
      })
    }
    return res.json({ status: "SIGNED_OUT", session_ref: result.session_ref, identity_id: result.identity_id })
  } catch (error) {
    clearSessionCookie(res, req)
    return res.status(error.statusCode || 503).json({
      status: "SIGN_OUT_UNVERIFIABLE",
      code: error.code || "SESSION_SIGN_OUT_FAILED",
    })
  }
})

app.get("/api/v1/pipelines", (req, res) => {
  try {
    res.setHeader("Cache-Control", "no-store")
    return res.json(auditRuntime.parallelStatus())
  } catch (error) {
    return res.status(503).json({ status: "UNVERIFIABLE", code: error.code || "PARALLEL_STATUS_UNAVAILABLE" })
  }
})
app.use((error, req, res, _next) => { logger.error("Unhandled error", { error: error.message, stack: error.stack }); res.status(500).json({ error: "Internal server error" }) })
app.use("*", (req, res) => res.status(404).json({ error: "Not found" }))
if (require.main === module) app.listen(PORT, HOST, () => console.log(`DevAssist API server running on ${HOST}:${PORT}`))
module.exports = app
