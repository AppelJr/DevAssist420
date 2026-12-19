"use strict";

const crypto = require("crypto");
const fs = require("fs");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { body, validationResult } = require("express-validator");
const winston = require("winston");
const { PQCProvider } = require("./pqc-provider");
const { LocalStateStore, canonicalJson } = require("./state-store");
const { createShortcutRoute, shortcutTaskBinding, createEvidenceRecorder, authorizationDecision } = require("./local-control-plane");
const { createInferenceProvider } = require("./inference-provider");
const { createParallelGateMiddleware } = require("./parallel-gate-middleware");
const { SafetyGovernor } = require("./safety-governor");

const app = express();
const HOST = process.env.HOST || "127.0.0.1";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const containerBindAllowed = process.env.ALLOW_CONTAINER_BIND === "true";
if (!LOOPBACK_HOSTS.has(HOST) && !(HOST === "0.0.0.0" && containerBindAllowed)) {
  throw new Error("DevAssist420 API may bind to 0.0.0.0 only inside an explicitly enabled container");
}
const PORT = Number(process.env.PORT || process.env.BRIDGE_PORT) || 9897;
const pqcProvider = new PQCProvider();
const pqcHealth = pqcProvider.health();
const stateStore = new LocalStateStore(undefined, { pqcProvider });
const evidenceKeyPair = pqcProvider.loadOrCreateKeyPair("evidence-signing");
const evidenceEmitter = createEvidenceRecorder({ pqcProvider, evidenceKeyPair });
const infer = createInferenceProvider();
const governor = new SafetyGovernor();
const rateLimitWindowMs = 15 * 60 * 1000;
const rateLimitMax = Number(process.env.DEVASSIST_RATE_LIMIT_MAX || 100);

function gateOnePublicKey() {
  if (process.env.GATEONE_AUTHORIZATION_PUBLIC_KEY_B64) return process.env.GATEONE_AUTHORIZATION_PUBLIC_KEY_B64.trim();
  const filePath = process.env.GATEONE_AUTHORIZATION_PUBLIC_KEY_PATH;
  if (!filePath) return null;
  const stat = fs.lstatSync(filePath);
  if (stat.isSymbolicLink() || !stat.isFile()) throw new Error("GateOne public key path must be a regular non-symlink file");
  return fs.readFileSync(filePath, "utf8").trim();
}
const gateOnePublicKeyB64 = gateOnePublicKey();
const verifyGateOneReceipt = (receipt, expected) =>
  pqcProvider.verifyGateOneReceipt(receipt, expected, gateOnePublicKeyB64);
app.locals.pqcProvider = pqcProvider;
app.locals.verifyGateOneReceipt = verifyGateOneReceipt;

const requireGate = createParallelGateMiddleware({ verifyReceipt: verifyGateOneReceipt });

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
    },
  },
}));
const allowedOrigins = (process.env.ALLOWED_ORIGINS || "http://127.0.0.1:9898,http://localhost:9898")
  .split(",").map((origin) => origin.trim()).filter(Boolean);
app.use(cors({
  origin: (origin, callback) => callback(null, !origin || allowedOrigins.includes(origin)),
  credentials: true,
  optionsSuccessStatus: 200,
}));
app.use("/api/", rateLimit({
  windowMs: rateLimitWindowMs,
  max: rateLimitMax,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    stateStore.recordUsage({ rateLimited: true });
    res.status(429).json({ error: "Rate limit exceeded", retryAfterSeconds: Math.ceil(rateLimitWindowMs / 1000) });
  },
}));
app.use(express.json({ limit: "10mb" }));
app.use(express.urlencoded({ extended: true, limit: "10mb" }));

app.use((req, res, next) => {
  const encoded = req.header("X-GateOne-Authorization-Receipt");
  if (!encoded) {
    req.sovereigntyAuthorization = null;
    return next();
  }
  if (encoded.length > 65536 || !/^[A-Za-z0-9_-]+$/.test(encoded)) {
    return res.status(400).json({ error: "Invalid GateOne receipt header", code: "GATEONE_RECEIPT_HEADER_INVALID" });
  }
  try {
    const receipt = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) throw new Error("invalid");
    req.sovereigntyAuthorization = receipt;
    return next();
  } catch {
    return res.status(400).json({ error: "Invalid GateOne receipt header", code: "GATEONE_RECEIPT_HEADER_INVALID" });
  }
});

const logger = winston.createLogger({
  level: "info",
  format: winston.format.combine(winston.format.timestamp(), winston.format.errors({ stack: true }), winston.format.json()),
  defaultMeta: { service: "devassist-api" },
  transports: [
    new winston.transports.File({ filename: "error.log", level: "error" }),
    new winston.transports.File({ filename: "combined.log" }),
  ],
});
if (process.env.NODE_ENV !== "production") logger.add(new winston.transports.Console({ format: winston.format.simple() }));

const validateChatInput = [
  body().custom((value) => {
    const message = value?.message;
    const messages = value?.messages;
    const validMessage = typeof message === "string" && message.trim().length > 0 && message.length <= 1000;
    const validMessages = Array.isArray(messages) && messages.length > 0 && messages.length <= 32 &&
      messages.every((entry) => entry && ["system", "user", "assistant"].includes(entry.role) &&
        typeof entry.content === "string" && entry.content.trim().length > 0 && entry.content.length <= 10000) &&
      messages.some((entry) => entry.role === "user");
    if (!validMessage && !validMessages) throw new Error("Provide message or a bounded messages array containing a user message");
    if (value?.stream !== undefined && value.stream !== false) throw new Error("Streaming is not supported");
    if (value?.context !== undefined && (!value.context || typeof value.context !== "object" ||
        Array.isArray(value.context) || Buffer.byteLength(JSON.stringify(value.context)) > 65536)) {
      throw new Error("context must be an object no larger than 64 KiB");
    }
    return true;
  }),
  body("deviceId").optional().isUUID(),
  body("timestamp").optional().isNumeric(),
  body("maxTokens").optional().isInt({ min: 1, max: 8192 }),
  body("max_tokens").optional().isInt({ min: 1, max: 8192 }),
  body("modelId").optional().isString().trim().isLength({ min: 1, max: 120 }),
  body("runtimeMode").optional().isIn(["offline", "hybrid", "online"]),
];

function binding(action, payload, capability, prefix) {
  const digest = pqcProvider.hash(Buffer.from(canonicalJson({ action, ...payload }), "utf8"));
  return { task_id: `${prefix}:${digest.slice(0, 32)}`, task_digest: digest, capability, scope: capability };
}

function memoryReadBinding() {
  return binding("memory.read", { resource: "memory-index" }, "memory.read", "memory-read");
}
function memoryCreateBinding(content, kind = "text") {
  const contentHash = pqcProvider.hash(Buffer.from(content.trim(), "utf8"));
  return binding("memory.create", { content_hash: contentHash, kind }, "memory.create", "memory-create");
}
function configBinding(action, value, capability, prefix) {
  return binding(action, { value }, capability, prefix);
}
function normalizedMessages(bodyValue) {
  return Array.isArray(bodyValue.messages) ? bodyValue.messages : [{ role: "user", content: bodyValue.message.trim() }];
}
function chatBinding(bodyValue) {
  const messages = normalizedMessages(bodyValue);
  const modelId = bodyValue.modelId || stateStore.selectedModel.id;
  const maxTokens = Number(bodyValue.maxTokens ?? bodyValue.max_tokens ?? stateStore.state.maxTokens);
  const runtimeMode = bodyValue.runtimeMode || stateStore.state.runtimeMode;
  const inputHash = pqcProvider.hash(Buffer.from(canonicalJson(messages), "utf8"));
  const result = binding("ai.inference", {
    input_hash: inputHash,
    model_id: modelId,
    max_tokens: maxTokens,
    runtime_mode: runtimeMode,
  }, "ai.inference", "chat");
  return { ...result, messages, modelId, maxTokens, runtimeMode };
}

function validateBinding(req, res, expected) {
  if (req.body?.task_id !== expected.task_id ||
      req.body?.task_digest !== expected.task_digest ||
      req.body?.capability !== expected.capability ||
      req.body?.scope !== expected.scope) {
    res.status(400).json({
      error: "Task binding does not match the actual request",
      code: "TASK_ENVELOPE_BINDING_MISMATCH",
      execution_performed: false,
    });
    return false;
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
    const responseText = await infer({
      messages: task.messages,
      maxTokens: task.maxTokens,
      modelId: task.modelId,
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
      authorization,
      safety,
      verdict: {
        action: "GATEONE_AUTHORIZED",
        algorithm: "ML-DSA-87",
        signature_status: "VERIFIED",
        final_output_hash: outputHash,
      },
      evidence,
    });
  } catch (error) {
    const unavailable = error.statusCode === 503;
    logger.warn("Chat inference unavailable", { code: error.code || "INFERENCE_ERROR" });
    const networkAccessed = ![
      "INFERENCE_PROVIDER_NOT_CONFIGURED", "INVALID_PROVIDER_URL",
      "NON_LOCAL_PROVIDER_BLOCKED", "INVALID_PROVIDER_TIMEOUT", "FETCH_UNAVAILABLE",
    ].includes(error.code);
    return res.status(unavailable ? 503 : 502).json({
      error: "Inference unavailable",
      code: error.code || "INFERENCE_ERROR",
      retryable: true,
      execution_performed: executionPerformed,
      evidence_recorded: evidenceRecorded,
      network_accessed: networkAccessed,
      external_network_accessed: false,
      network_scope: networkAccessed ? "loopback" : "none",
      authorization,
    });
  }
}

function handleConfigTask(req, res) {
  const { action, value } = req.body || {};
  let capability;
  if (action === "model.select" && typeof value === "string") capability = "model.select";
  else if (action === "runtime.mode" && ["offline", "hybrid", "online"].includes(value)) capability = "runtime.configure";
  else if (action === "runtime.max_tokens" && Number.isInteger(value) && value >= 1 && value <= 8192) capability = "runtime.configure";
  else return res.status(400).json({ error: "Unsupported config task", code: "CONFIG_TASK_INVALID" });
  return res.json(configBinding(action, { value }, capability, "config"));
}
function prepareModelSelectionTask(req, res, next) {
  const expected = configBinding("model.select", { value: req.body?.modelId }, "model.select", "config");
  if (!validateBinding(req, res, expected)) return;
  return next();
}
function prepareRuntimeModeTask(req, res, next) {
  const expected = configBinding("runtime.mode", { value: req.body?.runtimeMode }, "runtime.configure", "config");
  if (!validateBinding(req, res, expected)) return;
  return next();
}
function prepareMaxTokensTask(req, res, next) {
  const expected = configBinding("runtime.max_tokens", { value: Number(req.body?.maxTokens) }, "runtime.configure", "config");
  if (!validateBinding(req, res, expected)) return;
  return next();
}

app.get(["/api/v1/health", "/api/health"], handleHealthCheck);
app.get(["/api/v1/security/report", "/api/security/report"], handleSecurityReport);
app.get(["/api/v1/models", "/api/models"], handleModels);
app.post("/api/v1/config/authorization-task", handleConfigTask);
app.post(["/api/v1/models/active", "/api/models/active"], prepareModelSelectionTask, requireGate, handleModelSelection);
app.post(["/api/v1/runtime/mode", "/api/runtime/mode"], prepareRuntimeModeTask, requireGate, handleRuntimeMode);
app.post(["/api/v1/runtime/max-tokens", "/api/runtime/max-tokens"], prepareMaxTokensTask, requireGate, handleMaxTokens);

app.get("/api/v1/memory/authorization-task", handleMemoryReadTask);
app.post("/api/v1/memory/authorization-task", handleMemoryCreateTask);
app.get("/api/v1/memory/:id/delete-task", handleMemoryDeleteTask);
app.get(["/api/v1/memory", "/api/memory"], prepareMemoryReadTask, requireGate, handleMemoryList);
app.post(["/api/v1/memory", "/api/memory"], prepareMemoryCreateTask, requireGate, handleMemoryCreate);
app.delete(["/api/v1/memory/:id", "/api/memory/:id"], prepareMemoryDeleteTask, requireGate, handleMemoryDelete);

app.post("/api/v1/chat/authorization-task", validateChatInput, handleChatTask);
app.post(["/api/v1/chat", "/api/chat"], validateChatInput, prepareChatTask, requireGate, handleChat);
app.post("/api/v1/shortcut/authorization-task", handleShortcutTask);
app.post("/api/v1/shortcut/route", prepareShortcutTask, requireGate, createShortcutRoute({
  executeInference: ({ text, modelId, maxTokens }) => infer({
    messages: [{ role: "user", content: text }],
    maxTokens,
    modelId,
    context: { source: "shortcut" },
  }),
  stateStore,
  logger,
  pqcProvider,
  evidenceKeyPair,
  evidenceEmitter,
}));

app.use((error, req, res, _next) => {
  logger.error("Unhandled error", { error: error.message, stack: error.stack });
  res.status(500).json({ error: "Internal server error" });
});
app.use("*", (req, res) => res.status(404).json({ error: "Not found" }));
if (require.main === module) app.listen(PORT, HOST, () => console.log(`DevAssist API server running on ${HOST}:${PORT}`));
module.exports = app;
