"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { PQCProvider } = require("./pqc-provider");
const { isVerifiedAuthorization } = require("./parallel-gate-middleware");

const DEFAULT_MODELS = [
  { id: "local-text", label: "Local Text Model", type: "llm", supportsVision: false },
  { id: "local-vision", label: "Local Vision Model", type: "vlm", supportsVision: true },
];
const HASH_ALGORITHM = "BLAKE3-512";
const SIGNATURE_ALGORITHM = "ML-DSA-87";
const LEGACY_STATE_PATH = path.join(__dirname, ".devassist-state.json");

function defaultStatePath() {
  return process.env.DEVASSIST_STATE_PATH ||
    path.join(os.homedir(), ".local", "state", "devassist420", "state.json");
}

function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function stateError(message, code, statusCode = 500) {
  const error = new Error(message);
  error.code = code;
  error.statusCode = statusCode;
  return error;
}

class LocalStateStore {
  constructor(filePath = defaultStatePath(), { pqcProvider = new PQCProvider(), keyDir } = {}) {
    this.filePath = filePath;
    this.pqcProvider = pqcProvider;
    this.keyPair = this.pqcProvider.loadOrCreateKeyPair("memory-signing", keyDir);
    this.state = this.load();
  }

  load() {
    if (!fs.existsSync(this.filePath)) {
      if (this.filePath !== LEGACY_STATE_PATH && fs.existsSync(LEGACY_STATE_PATH)) {
        throw stateError(
          "Legacy in-repository state exists; explicit HMAC-to-ML-DSA migration is required",
          "LEGACY_HMAC_STATE_REQUIRES_MIGRATION",
        );
      }
      return this.defaultState();
    }
    const stat = fs.lstatSync(this.filePath);
    if (stat.isSymbolicLink() || !stat.isFile() || (stat.mode & 0o777) !== 0o600) {
      throw stateError("State file must be a regular mode-0600 file", "STATE_FILE_PERMISSIONS_INVALID");
    }
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
    } catch {
      throw stateError("State file is corrupt; original file was preserved", "STATE_STORE_CORRUPT");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !Array.isArray(parsed.memory)) {
      throw stateError("State file schema is invalid; original file was preserved", "STATE_STORE_SCHEMA_INVALID");
    }
    const state = { ...this.defaultState(), ...parsed };
    for (const entry of state.memory) {
      if (entry?.signature_algorithm === "HMAC-SHA256" || !entry?.signature_algorithm) {
        throw stateError(
          "Legacy HMAC memory entries require explicit owner-authorized migration",
          "LEGACY_HMAC_STATE_REQUIRES_MIGRATION",
        );
      }
      if (!this.verifyMemoryEntry(entry)) {
        throw stateError("Memory entry signature or BLAKE3 digest is invalid", "STATE_STORE_INTEGRITY_FAILURE");
      }
    }
    return state;
  }

  defaultState() {
    return {
      runtimeMode: "offline",
      selectedModelId: DEFAULT_MODELS[0].id,
      maxTokens: 2048,
      memory: [],
      usage: { requests: 0, rateLimitedResponses: 0, lastRequestAt: null },
    };
  }

  persist() {
    const directory = path.dirname(this.filePath);
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const directoryInfo = fs.lstatSync(directory);
    if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
      throw stateError("State directory must be a real directory", "STATE_DIRECTORY_INVALID");
    }
    // Do not chmod a caller-supplied shared sticky directory such as /tmp.
    // Private application directories are tightened; sticky shared parents
    // rely on mode-0600 files and no-follow opens instead.
    const directoryMode = directoryInfo.mode & 0o7777;
    const stickySharedDirectory = (directoryMode & 0o1000) !== 0;
    if (!stickySharedDirectory && (directoryMode & 0o077) !== 0) {
      fs.chmodSync(directory, 0o700);
    }
    const temporary = `${this.filePath}.${process.pid}.${crypto.randomUUID()}.tmp`;
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(temporary, flags, 0o600);
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, JSON.stringify(this.state, null, 2) + "\n", "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(temporary, this.filePath);
    const directoryFd = fs.openSync(directory, fs.constants.O_RDONLY);
    try { fs.fsyncSync(directoryFd); } finally { fs.closeSync(directoryFd); }
  }

  get supportedModels() { return DEFAULT_MODELS; }
  get selectedModel() {
    return this.supportedModels.find((model) => model.id === this.state.selectedModelId) || this.supportedModels[0];
  }

  setRuntimeMode(runtimeMode) {
    if (runtimeMode !== "offline") {
      throw stateError(
        "Requested runtime mode has no registered provider execution path",
        "RUNTIME_MODE_NOT_BOUND",
        409
      );
    }
    this.state.runtimeMode = runtimeMode;
    this.persist();
    return this.state.runtimeMode;
  }

  selectModel(modelId) {
    const model = this.supportedModels.find((entry) => entry.id === modelId);
    if (!model) throw new Error("Unsupported model");
    this.state.selectedModelId = model.id;
    this.persist();
    return model;
  }

  setMaxTokens(maxTokens) {
    const parsed = Number(maxTokens);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 8192) throw new Error("Max tokens must be between 1 and 8192");
    this.state.maxTokens = parsed;
    this.persist();
    return parsed;
  }

  memoryPayload(entry) {
    return {
      id: entry.id,
      content: entry.content,
      kind: entry.kind,
      author: entry.author,
      createdAt: entry.createdAt,
    };
  }

  verifyMemoryEntry(entry) {
    try {
      if (!entry || entry.hash_algorithm !== HASH_ALGORITHM || entry.signature_algorithm !== SIGNATURE_ALGORITHM) return false;
      if (entry.signer_key_fingerprint !== this.keyPair.fingerprint) return false;
      const digest = this.pqcProvider.hash(Buffer.from(canonicalJson(this.memoryPayload(entry)), "utf8"));
      if (digest !== entry.payload_hash) return false;
      return this.pqcProvider.verify(
        Buffer.from(digest, "hex"),
        Buffer.from(entry.signature_b64, "base64"),
        this.keyPair.publicKey,
      );
    } catch {
      return false;
    }
  }

  memoryDeleteTask(entry) {
    const target = `devassist420://memory/${entry.id}`;
    const input = {
      action: "memory.delete",
      resource_id: entry.id,
      resource_hash: entry.payload_hash,
    };
    return {
      task_id: `memory-delete:${entry.id}`,
      capability_id: "memory.delete",
      capability: "memory.delete",
      scope: "memory.delete",
      target,
      intent: "memory.delete",
      task_payload: {
        operation: "memory.delete",
        target,
        capability_id: "memory.delete",
        capability: "memory.delete",
        scope: "memory.delete",
        input,
      },
    };
  }

  presentMemoryEntry(entry) {
    return { ...entry, delete_task: this.memoryDeleteTask(entry) };
  }

  addMemory({ content, kind = "text", author = "unverified", signature } = {}) {
    if (signature !== undefined) throw new Error("Caller-supplied memory signatures are not accepted");
    if (typeof content !== "string" || !content.trim()) throw new Error("Memory content is required");
    if (typeof kind !== "string" || !kind.trim()) throw new Error("Memory kind is required");
    if (typeof author !== "string" || !author.trim()) throw new Error("Memory author identity is required");
    const payload = {
      id: crypto.randomUUID(),
      content: content.trim(),
      kind,
      author,
      createdAt: new Date().toISOString(),
    };
    const payloadHash = this.pqcProvider.hash(Buffer.from(canonicalJson(payload), "utf8"));
    const signatureBytes = this.pqcProvider.sign(Buffer.from(payloadHash, "hex"), this.keyPair.secretKey);
    const entry = {
      ...payload,
      hash_algorithm: HASH_ALGORITHM,
      signature_algorithm: SIGNATURE_ALGORITHM,
      payload_hash: payloadHash,
      signature_b64: signatureBytes.toString("base64"),
      signer_key_fingerprint: this.keyPair.fingerprint,
    };
    this.state.memory.unshift(entry);
    this.persist();
    return this.presentMemoryEntry(entry);
  }

  getMemory(id) {
    const entry = this.state.memory.find((memory) => memory.id === id);
    if (!entry) return null;
    if (!this.verifyMemoryEntry(entry)) throw stateError("Memory entry integrity verification failed", "STATE_STORE_INTEGRITY_FAILURE");
    return this.presentMemoryEntry(entry);
  }

  deleteMemory(id, { confirmDelete, authorization, taskEnvelope, taskPayload } = {}) {
    if (confirmDelete !== true) throw stateError("Deletion requires explicit confirmation", "MEMORY_DELETE_CONFIRMATION_REQUIRED", 403);
    const entry = this.state.memory.find((memory) => memory.id === id);
    if (!entry) throw stateError("Memory entry not found", "MEMORY_NOT_FOUND", 404);
    if (!this.verifyMemoryEntry(entry)) throw stateError("Memory entry integrity verification failed", "STATE_STORE_INTEGRITY_FAILURE", 409);
    const task = this.memoryDeleteTask(entry);
    let envelopeDigest = null;
    let payloadDigest = null;
    try {
      const unsignedEnvelope = { ...taskEnvelope };
      delete unsignedEnvelope.signature_b64;
      delete unsignedEnvelope.digest;
      envelopeDigest = this.pqcProvider.hash(Buffer.from(canonicalJson(unsignedEnvelope), "utf8"));
      payloadDigest = this.pqcProvider.hash(Buffer.from(canonicalJson(taskPayload), "utf8"));
    } catch {
      throw stateError("Deletion task envelope is malformed", "GATEONE_AUTHORIZATION_REQUIRED", 403);
    }
    const expiry = Date.parse(authorization?.expires_at_utc);
    const validAuthorization =
      isVerifiedAuthorization(authorization) &&
      authorization.issuer === "gateone" &&
      authorization.decision === "ALLOW" &&
      authorization.signature_verified === true &&
      authorization.hash_algorithm === HASH_ALGORITHM &&
      authorization.signature_algorithm === SIGNATURE_ALGORITHM &&
      authorization.capability === task.capability_id &&
      authorization.task_id === task.task_id &&
      authorization.task_digest === taskEnvelope?.digest &&
      typeof authorization.authorization_id === "string" &&
      authorization.authorization_id.length > 0 &&
      authorization.identity_id === entry.author &&
      Array.isArray(authorization.scopes) &&
      authorization.scopes.includes(task.scope) &&
      Number.isFinite(expiry) &&
      expiry > Date.now() &&
      taskEnvelope?.schema_version === "sovereignty.genesis.task-envelope.v3" &&
      taskEnvelope.hash_algorithm === HASH_ALGORITHM &&
      taskEnvelope.signature_algorithm === SIGNATURE_ALGORITHM &&
      taskEnvelope.envelope_id === task.task_id &&
      taskEnvelope.digest === envelopeDigest &&
      taskEnvelope.actor === entry.author &&
      taskEnvelope.intent === task.intent &&
      taskEnvelope.target === task.target &&
      taskEnvelope.constraints?.payload_digest === payloadDigest &&
      Array.isArray(taskEnvelope.constraints?.scope) &&
      taskEnvelope.constraints.scope.includes(task.scope) &&
      typeof taskEnvelope.signature_b64 === "string" &&
      sameStringSet(taskEnvelope.constraints.scope, authorization.scopes) &&
      sameJson(taskPayload, task.task_payload);
    if (!validAuthorization) {
      throw stateError("Deletion requires a verified, task-bound GateOne v2 ML-DSA-87 receipt", "GATEONE_AUTHORIZATION_REQUIRED", 403);
    }
    this.state.memory = this.state.memory.filter((memory) => memory.id !== id);
    this.persist();
    return true;
  }

  recordUsage({ rateLimited = false } = {}) {
    this.state.usage.requests += 1;
    this.state.usage.lastRequestAt = new Date().toISOString();
    if (rateLimited) this.state.usage.rateLimitedResponses += 1;
    this.persist();
  }

  getSecurityReport() {
    const usage = this.state.usage;
    const alerts = [];
    if (usage.rateLimitedResponses > 0) alerts.push("Rate limiting has been triggered at least once.");
    if (this.state.memory.length > 0) alerts.push("Memory entries are BLAKE3-512 hashed and ML-DSA-87 signed; deletion requires GateOne v2 authorization.");
    return {
      runtimeMode: this.state.runtimeMode,
      localFirst: true,
      networkScope: "loopback",
      selectedModel: this.selectedModel,
      supportedModels: this.supportedModels,
      maxTokens: this.state.maxTokens,
      memory: {
        count: this.state.memory.length,
        deleteGateEnabled: true,
        signedEntries: this.state.memory.filter((entry) => this.verifyMemoryEntry(entry)).length,
        hashAlgorithm: HASH_ALGORITHM,
        signatureAlgorithm: SIGNATURE_ALGORITHM,
        deleteAuthorization: "GateOne v2 ML-DSA-87 receipt",
      },
      usage: {
        requests: usage.requests,
        rateLimitedResponses: usage.rateLimitedResponses,
        lastRequestAt: usage.lastRequestAt,
        alerts,
      },
      signature: {
        algorithm: SIGNATURE_ALGORITHM,
        hashAlgorithm: HASH_ALGORITHM,
        memoryDeleteAuthorization: "GateOne v2 receipt required",
      },
    };
  }

  listMemory() {
    return this.state.memory.map((entry) => {
      if (!this.verifyMemoryEntry(entry)) throw stateError("Memory entry integrity verification failed", "STATE_STORE_INTEGRITY_FAILURE");
      return this.presentMemoryEntry(entry);
    });
  }
}

function sameJson(left, right) {
  return canonicalJson(left) === canonicalJson(right);
}

function sameStringSet(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right)) return false;
  const a = [...new Set(left)].sort();
  const b = [...new Set(right)].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

module.exports = { LocalStateStore, canonicalJson, HASH_ALGORITHM, SIGNATURE_ALGORITHM };
