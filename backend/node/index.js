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
  if (typeof infer.preflight === "function") infer.preflight()
  const invocationRef = crypto.randomUUID()
  try {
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

  let output
  let providerFailure = null
  try {
    output = await infer(options)
  } catch (error) {
    providerFailure = error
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
    error.executionPerformed = true
    throw error
  }

  if (providerFailure) {
    providerFailure.executionPerformed = true
    throw providerFailure
  }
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
const protectedExecutionPaths = ["/api/v1/chat", "/api/chat", "/api/v1/shortcut/route"]
const protectedPostPaths = [
  "/api/v1/models/active", "/api/models/active",
  "/api/v1/runtime/mode", "/api/runtime/mode",
  "/api/v1/runtime/max-tokens", "/api/runtime/max-tokens",
  "/api/v1/memory", "/api/memory",
  "/api/v1/memory/query", "/api/memory/query",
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
    return res.status(503).json({
      error: "Authorization evidence could not be recorded",
      code: "SCAR_AUTHORIZATION_EVIDENCE_FAILED",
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
function handleMemoryCreate(req, res) { try { res.status(201).json({ memory: stateStore.addMemory(req.body) }) } catch (error) { res.status(400).json({ error: error.message }) } }
function handleMemoryDelete(req, res) { try { stateStore.deleteMemory(req.params.id, { confirmDelete: req.header("X-DevAssist-Confirm-Delete") === "true", signature: req.header("X-DevAssist-Delete-Signature") }); res.status(204).end() } catch (error) { res.status(error.statusCode || 400).json({ error: error.message }) } }
async function handleChat(req, res) {
  const errors = validationResult(req)
  if (!errors.isEmpty()) {
    return res.status(400).json({ error: "Validation failed", details: errors.array() })
  }
  return true;
}

function handleHealthCheck(req, res) {
  res.json({
    status: "healthy",
    timestamp: new Date().toISOString(),
    version: "4.2.0",
    localFirst: true,
    network_scope: "loopback",
    pqc_provider: pqcHealth,
    gateone_verifier_configured: Boolean(gateOnePublicKeyB64),
  });
}
function handleSecurityReport(req, res) { res.json(stateStore.getSecurityReport()); }
function handleModels(req, res) { res.json({ active: stateStore.selectedModel, models: stateStore.supportedModels }); }

function handleModelSelection(req, res) {
  try { res.json({ active: stateStore.selectModel(req.body.modelId), authorization: req.parallelAuthorization }); }
  catch (error) { res.status(400).json({ error: error.message }); }
}
function handleRuntimeMode(req, res) {
  try { res.json({ runtimeMode: stateStore.setRuntimeMode(req.body.runtimeMode), authorization: req.parallelAuthorization }); }
  catch (error) { res.status(400).json({ error: error.message }); }
}
function handleMaxTokens(req, res) {
  try { res.json({ maxTokens: stateStore.setMaxTokens(req.body.maxTokens), authorization: req.parallelAuthorization }); }
  catch (error) { res.status(400).json({ error: error.message }); }
}

function handleMemoryReadTask(req, res) { res.json(memoryReadBinding()); }
function handleMemoryCreateTask(req, res) {
  if (typeof req.body?.content !== "string" || !req.body.content.trim()) {
    return res.status(400).json({ error: "content is required", code: "MEMORY_CONTENT_REQUIRED" });
  }
  return res.json(memoryCreateBinding(req.body.content, req.body.kind || "text"));
}
function handleMemoryDeleteTask(req, res) {
  try {
    const entry = stateStore.getMemory(req.params.id);
    if (!entry) return res.status(404).json({ error: "Memory entry not found" });
    return res.json(entry.delete_task);
  } catch (error) {
    return res.status(error.statusCode || 409).json({ error: error.message, code: error.code });
  }
}
function prepareMemoryReadTask(req, res, next) {
  req.body = memoryReadBinding();
  return next();
}
function prepareMemoryCreateTask(req, res, next) {
  if (typeof req.body?.content !== "string" || !req.body.content.trim()) {
    return res.status(400).json({ error: "content is required", code: "MEMORY_CONTENT_REQUIRED" });
  }
  const expected = memoryCreateBinding(req.body.content, req.body.kind || "text");
  if (!validateBinding(req, res, expected)) return;
  return next();
}
function prepareMemoryDeleteTask(req, res, next) {
  try {
    const entry = stateStore.getMemory(req.params.id);
    if (!entry) return res.status(404).json({ error: "Memory entry not found" });
    req.body = entry.delete_task;
    return next();
  } catch (error) {
    return res.status(error.statusCode || 409).json({ error: error.message, code: error.code });
  }
}
function handleMemoryList(req, res) { res.json({ memory: stateStore.listMemory() }); }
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

function handleShortcutTask(req, res) {
  if (typeof req.body?.text !== "string" || !req.body.text.trim()) {
    return res.status(400).json({ error: "text is required", code: "SHORTCUT_TEXT_REQUIRED" });
  }
  return res.json(shortcutTaskBinding({
    text: req.body.text,
    modelId: stateStore.selectedModel.id,
    maxTokens: stateStore.state.maxTokens,
    pqcProvider,
  }));
}
function prepareShortcutTask(req, res, next) {
  if (typeof req.body?.text !== "string" || !req.body.text.trim()) {
    return res.status(400).json({ error: "text is required", code: "SHORTCUT_TEXT_REQUIRED" });
  }
  const expected = shortcutTaskBinding({
    text: req.body.text,
    modelId: stateStore.selectedModel.id,
    maxTokens: stateStore.state.maxTokens,
    pqcProvider,
  });
  if (!validateBinding(req, res, expected)) return;
  return next();
}

function handleChatTask(req, res) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return res.status(400).json({ error: "Validation failed", details: errors.array() });
  return res.json(chatBinding(req.body));
}
function prepareChatTask(req, res, next) {
  const expected = chatBinding(req.body);
  if (!validateBinding(req, res, expected)) return;
  req.chatTask = expected;
  return next();
}
async function handleChat(req, res) {
  const task = req.chatTask;
  const requestId = crypto.randomUUID();
  const authorization = authorizationDecision({
    requestId,
    capability: task.capability,
    scope: task.scope,
    gateAuthorization: req.parallelAuthorization,
    evidenceEmitter,
  });
  if (authorization.decision !== "GATEONE_AUTHORIZED") {
    return res.status(403).json({
      error: "GateOne authorization required",
      code: "GATEONE_AUTHORIZATION_REQUIRED",
      authorization,
      execution_performed: false,
      network_accessed: false,
    });
  }
  const safety = governor.evaluate({
    capability: "ai.inference",
    consent: true,
    scopeMatch: true,
    circuitState: "closed",
    text: task.messages.map((entry) => entry.content).join("\n"),
  });
  if (safety.decision !== "allow") {
    return res.status(403).json({ error: "Safety policy denied inference", authorization, safety, execution_performed: false });
  }
  let executionPerformed = false;
  let evidenceRecorded = false;
  try {
    const responseText = await auditedInfer(req.auditContext, {
      messages: normalizedMessages,
      maxTokens: boundedMaxTokens,
      modelId,
      context: req.body.context && typeof req.body.context === "object" && !Array.isArray(req.body.context)
        ? req.body.context : {},
    });
    if (typeof responseText !== "string" || !responseText.trim()) {
      const error = new Error("Inference provider returned no usable text");
      error.code = "INVALID_INFERENCE_RESULT";
      error.statusCode = 502;
      throw error;
    }
    executionPerformed = true;
    stateStore.recordUsage();
    const outputHash = pqcProvider.hash(Buffer.from(responseText, "utf8"));
    const evidence = evidenceEmitter({
      event_id: `evidence-${crypto.randomUUID()}`,
      type: "local_inference_completed",
      request_id: requestId,
      task_id: task.task_id,
      task_digest: task.task_digest,
      capability: task.capability,
      identity_id: authorization.identity_id,
      authorization_id: authorization.authorization_id,
      provenance_sequence: authorization.provenance_sequence,
      input_hash: pqcProvider.hash(Buffer.from(canonicalJson(task.messages), "utf8")),
      output_hash: outputHash,
      timestamp: new Date().toISOString(),
      execution_performed: true,
      network_accessed: true,
      external_network_accessed: false,
      network_scope: "loopback",
    });
    evidenceRecorded = evidence.recorded === true && evidence.signature_status === "VERIFIED";
    if (!evidenceRecorded) throw new Error("Inference SCAR receipt was not sealed");
    return res.json({
      message: responseText,
      response: responseText,
      model: task.modelId,
      runtimeMode: task.runtimeMode,
      maxTokens: task.maxTokens,
      timestamp: Date.now(),
      network_accessed: true,
      external_network_accessed: false,
      network_scope: "loopback",
      audit: { session_ref: req.auditContext.session_ref, turn_ref: req.auditContext.turn_ref, turn_sequence: req.auditContext.turn_sequence, ulpa_status: req.auditContext.ulpa_status || "NO_PROVIDER_INVOCATION", invocation_ref: req.auditContext.invocation_ref || null, invocation_start_status: req.auditContext.invocation_start_status || "NOT_APPLICABLE" },
    })
  } catch (error) {
    const unavailable = error.statusCode === 503;
    logger.warn("Chat inference unavailable", { code: error.code || "INFERENCE_ERROR" });
    const networkAccessed = ![
      "INFERENCE_PROVIDER_NOT_CONFIGURED",
      "INVALID_PROVIDER_URL",
      "NON_LOCAL_PROVIDER_BLOCKED",
      "INVALID_PROVIDER_TIMEOUT",
      "FETCH_UNAVAILABLE",
      "SCAR_WRITE_FAILED",
    ].includes(error.code)
    res.status(unavailable ? 503 : 502).json({
      error: "Inference unavailable",
      code: error.code || "INFERENCE_ERROR",
      retryable: true,
      execution_performed: executionPerformed,
      evidence_recorded: evidenceRecorded,
      network_accessed: networkAccessed,
      external_network_accessed: false,
      network_scope: networkAccessed ? "loopback" : "none",
      execution_performed: error.executionPerformed === true,
      evidence_recorded: req.auditContext.ulpa_status === "RECORDED_UNVERIFIABLE",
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
  try { res.json({ entries: auditRuntime.ulpaEntries(), verification: require("./audit-runtime").verifyChain(auditRuntime.ulpaPath, "sha256"), reporting_currency: "USD" }) }
  catch (error) { res.status(503).json({ status: "UNVERIFIABLE", error: error.message }) }
})
app.use((error, req, res, _next) => { logger.error("Unhandled error", { error: error.message, stack: error.stack }); res.status(500).json({ error: "Internal server error" }) })
app.use("*", (req, res) => res.status(404).json({ error: "Not found" }))
if (require.main === module) app.listen(PORT, HOST, () => console.log(`DevAssist API server running on ${HOST}:${PORT}`))
module.exports = app
