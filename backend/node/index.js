const express = require("express")
const cors = require("cors")
const helmet = require("helmet")
const rateLimit = require("express-rate-limit")
const { body, validationResult } = require("express-validator")
const winston = require("winston")
const { LocalStateStore } = require("./state-store")
const { createShortcutRoute } = require("./local-control-plane")
const { createInferenceProvider } = require("./inference-provider")
const { requireParallelGateAuthorization } = require("./parallel-gate-middleware")
const { createGateOneReceiptVerifier } = require("./gateone-receipt-verifier")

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
const rateLimitWindowMs = 15 * 60 * 1000
const rateLimitMax = Number(process.env.DEVASSIST_RATE_LIMIT_MAX || 100)

app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'"], imgSrc: ["'self'", "data:", "https:"] } } }))
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "http://127.0.0.1:9898,http://localhost:9898").split(",").map((origin) => origin.trim()).filter(Boolean)
app.use(cors({ origin: (origin, callback) => callback(null, !origin || allowedOrigins.includes(origin)), credentials: true, optionsSuccessStatus: 200 }))
app.use("/api/", rateLimit({ windowMs: rateLimitWindowMs, max: rateLimitMax, standardHeaders: true, legacyHeaders: false, handler: (req, res) => { stateStore.recordUsage({ rateLimited: true }); res.status(429).json({ error: "Rate limit exceeded", retryAfterSeconds: Math.ceil(rateLimitWindowMs / 1000) }) } }))
app.use(express.json({ limit: "10mb" }))
app.use(express.urlencoded({ extended: true, limit: "10mb" }))

const logger = winston.createLogger({ level: "info", format: winston.format.combine(winston.format.timestamp(), winston.format.errors({ stack: true }), winston.format.json()), defaultMeta: { service: "devassist-api" }, transports: [new winston.transports.File({ filename: "error.log", level: "error" }), new winston.transports.File({ filename: "combined.log" })] })
if (process.env.NODE_ENV !== "production") logger.add(new winston.transports.Console({ format: winston.format.simple() }))

// GateOne v2 is the only authorization source for inference. The verifier
// uses a fixed local Python adapter; missing local PQC/trust configuration
// leaves health available but denies inference with a visible 503.
app.locals.verifyGateOneReceipt = createGateOneReceiptVerifier()
app.locals.parallelRequiredCapability = "ai.inference"
app.locals.parallelAudience = "devassist420"
app.locals.buildParallelTaskPayload = (req) => {
  const body = req.body || {}
  const normalizedMessages = Array.isArray(body.messages)
    ? body.messages
    : [{ role: "user", content: String(body.message || "").trim() }]
  const requestedMaxTokens = body.maxTokens ?? body.max_tokens
  const maxTokens = Number(requestedMaxTokens ?? stateStore.state.maxTokens)
  const modelId = typeof body.modelId === "string" && body.modelId
    ? body.modelId
    : stateStore.selectedModel.id
  const context = body.context && typeof body.context === "object" && !Array.isArray(body.context)
    ? body.context
    : {}
  return {
    messages: normalizedMessages,
    model_id: modelId,
    max_tokens: maxTokens,
    context,
  }
}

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

  const { runtimeMode } = req.body
  // Use the exact server-built payload that GateOne authorized. Do not read
  // mutable runtime defaults again after the asynchronous verifier returns.
  const taskPayload = req.parallelTaskPayload
  if (!taskPayload) {
    return res.status(503).json({ error: "Inference unavailable", code: "AUTHORIZED_TASK_PAYLOAD_MISSING", retryable: false, execution_performed: false })
  }
  const normalizedMessages = taskPayload.messages
  const boundedMaxTokens = taskPayload.max_tokens
  const effectiveModelId = taskPayload.model_id
  const effectiveContext = taskPayload.context

  // Request overrides must never mutate persistent runtime configuration.
  const effectiveRuntimeMode = runtimeMode || stateStore.state.runtimeMode

  try {
    const responseText = await infer({
      messages: normalizedMessages,
      maxTokens: boundedMaxTokens,
      modelId: effectiveModelId,
      context: effectiveContext,
    })
    stateStore.recordUsage()
    res.json({
      message: responseText,
      response: responseText,
      model: effectiveModelId,
      runtimeMode: effectiveRuntimeMode,
      maxTokens: boundedMaxTokens,
      timestamp: Date.now(),
      network_accessed: true,
      external_network_accessed: false,
      network_scope: "loopback",
    })
  } catch (error) {
    const unavailable = error.statusCode === 503
    logger.warn("Chat inference unavailable", { code: error.code || "INFERENCE_ERROR" })
    const networkAccessed = ![
      "INFERENCE_PROVIDER_NOT_CONFIGURED",
      "INVALID_PROVIDER_URL",
      "NON_LOCAL_PROVIDER_BLOCKED",
      "INVALID_PROVIDER_TIMEOUT",
      "FETCH_UNAVAILABLE",
    ].includes(error.code)
    res.status(unavailable ? 503 : 502).json({
      error: "Inference unavailable",
      code: error.code || "INFERENCE_ERROR",
      retryable: true,
      network_accessed: networkAccessed,
      external_network_accessed: false,
      network_scope: networkAccessed ? "loopback" : "none",
    })
  }
}

app.get(["/api/v1/health", "/api/health"], handleHealthCheck)
app.get(["/api/v1/security/report", "/api/security/report"], handleSecurityReport)
app.get(["/api/v1/models", "/api/models"], handleModels)
app.post(["/api/v1/models/active", "/api/models/active"], handleModelSelection)
app.post(["/api/v1/runtime/mode", "/api/runtime/mode"], handleRuntimeMode)
app.post(["/api/v1/runtime/max-tokens", "/api/runtime/max-tokens"], handleMaxTokens)
app.get(["/api/v1/memory", "/api/memory"], handleMemoryList)
app.post(["/api/v1/memory", "/api/memory"], handleMemoryCreate)
app.delete(["/api/v1/memory/:id", "/api/memory/:id"], handleMemoryDelete)
app.post(["/api/v1/chat", "/api/chat"], validateChatInput, requireParallelGateAuthorization, handleChat)
app.post("/api/v1/shortcut/route", createShortcutRoute({ executeInference: ({ text, modelId, maxTokens }) => infer({ messages: [{ role: "user", content: text }], maxTokens, modelId, context: { source: "shortcut" } }), stateStore, logger }))
app.use((error, req, res, _next) => { logger.error("Unhandled error", { error: error.message, stack: error.stack }); res.status(500).json({ error: "Internal server error" }) })
app.use("*", (req, res) => res.status(404).json({ error: "Not found" }))
if (require.main === module) app.listen(PORT, HOST, () => console.log(`DevAssist API server running on ${HOST}:${PORT}`))
module.exports = app
