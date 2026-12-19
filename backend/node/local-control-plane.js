"use strict";

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { SafetyGovernor } = require("./safety-governor");
const { canonicalJson } = require("./state-store");

const MAX_TEXT_LENGTH = 10000;
const REMOTE_URL_PATTERN = /\bhttps?:\/\/(?!127\.0\.0\.1(?::\d+)?(?:\/|$)|localhost(?::\d+)?(?:\/|$))[^\s]+/i;
const HASH_ALGORITHM = "BLAKE3-512";
const SIGNATURE_ALGORITHM = "ML-DSA-87";
const ZERO_HASH = "0".repeat(128);
const LEGACY_EVIDENCE_PATH = path.join(__dirname, ".devassist-evidence.jsonl");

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

function evidenceError(message, code) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function readLedgerHead(target, pqcProvider, keyPair) {
  if (!fs.existsSync(target)) return ZERO_HASH;
  const stat = fs.lstatSync(target);
  if (stat.isSymbolicLink() || !stat.isFile() || (stat.mode & 0o777) !== 0o600) {
    throw evidenceError("SCAR ledger must be a regular mode-0600 file", "SCAR_LEDGER_PERMISSIONS_INVALID");
  }
  const lines = fs.readFileSync(target, "utf8").split(/\r?\n/).filter(Boolean);
  let previousHash = ZERO_HASH;
  for (const line of lines) {
    let record;
    try { record = JSON.parse(line); }
    catch { throw evidenceError("SCAR ledger contains malformed JSON; append refused", "SCAR_LEDGER_CORRUPT"); }
    const { entry_hash: entryHash, signature_b64: signatureB64, signer_key_fingerprint: fingerprint, ...unsigned } = record;
    if (unsigned.previous_hash !== previousHash || unsigned.hash_algorithm !== HASH_ALGORITHM ||
        unsigned.signature_algorithm !== SIGNATURE_ALGORITHM || fingerprint !== keyPair.fingerprint) {
      throw evidenceError("SCAR ledger chain or signer binding is invalid", "SCAR_LEDGER_CHAIN_INVALID");
    }
    const calculated = pqcProvider.hash(Buffer.from(canonicalJson(unsigned), "utf8"));
    if (calculated !== entryHash || !pqcProvider.verify(
      Buffer.from(entryHash, "hex"), Buffer.from(signatureB64 || "", "base64"), keyPair.publicKey,
    )) {
      throw evidenceError("SCAR ledger signature or digest verification failed", "SCAR_LEDGER_SIGNATURE_INVALID");
    }
    previousHash = entryHash;
  }
  return previousHash;
}

function createEvidenceRecorder({ pqcProvider, evidenceKeyPair, filePath = evidenceFile() } = {}) {
  if (!pqcProvider || !evidenceKeyPair?.secretKey || !evidenceKeyPair?.publicKey) {
    throw new TypeError("a real liboqs provider and evidence signing keypair are required");
  }
  return function recordEvidence(event) {
    if (filePath !== LEGACY_EVIDENCE_PATH && !fs.existsSync(filePath) && fs.existsSync(LEGACY_EVIDENCE_PATH)) {
      throw evidenceError("Legacy unsigned evidence exists; explicit owner-authorized migration is required", "LEGACY_UNSIGNED_EVIDENCE_REQUIRES_MIGRATION");
    }
    const directory = path.dirname(filePath);
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const directoryInfo = fs.lstatSync(directory);
    if (directoryInfo.isSymbolicLink() || !directoryInfo.isDirectory()) {
      throw evidenceError("SCAR directory must be a real directory", "SCAR_DIRECTORY_INVALID");
    }
    fs.chmodSync(directory, 0o700);
    const previousHash = readLedgerHead(filePath, pqcProvider, evidenceKeyPair);
    const eventId = event.event_id || `evidence-${crypto.randomUUID()}`;
    const unsigned = {
      ...event,
      event_id: eventId,
      timestamp: event.timestamp || new Date().toISOString(),
      previous_hash: previousHash,
      hash_algorithm: HASH_ALGORITHM,
      signature_algorithm: SIGNATURE_ALGORITHM,
    };
    const entryHash = pqcProvider.hash(Buffer.from(canonicalJson(unsigned), "utf8"));
    const signature = pqcProvider.sign(Buffer.from(entryHash, "hex"), evidenceKeyPair.secretKey);
    if (!pqcProvider.verify(Buffer.from(entryHash, "hex"), signature, evidenceKeyPair.publicKey)) {
      throw evidenceError("SCAR signature self-verification failed", "SCAR_SIGNATURE_SELF_CHECK_FAILED");
    }
    const record = {
      ...unsigned,
      entry_hash: entryHash,
      signature_b64: signature.toString("base64"),
      signer_key_fingerprint: evidenceKeyPair.fingerprint,
    };
    const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND |
      (fs.constants.O_NOFOLLOW || 0);
    const fd = fs.openSync(filePath, flags, 0o600);
    try {
      fs.fchmodSync(fd, 0o600);
      fs.writeFileSync(fd, JSON.stringify(record) + "\n", "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return {
      recorded: true,
      event_id: eventId,
      entry_hash: entryHash,
      hash_algorithm: HASH_ALGORITHM,
      signature_algorithm: SIGNATURE_ALGORITHM,
      signature_status: "VERIFIED",
      signer_key_fingerprint: evidenceKeyPair.fingerprint,
      network_accessed: event.network_accessed === true,
      external_network_accessed: event.external_network_accessed === true,
      network_scope: event.network_scope || "none",
    };
  };
}

function validateRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return "Request body must be a JSON object";
  if (typeof body.text !== "string" || !body.text.trim()) return "text must be a non-empty string";
  if (body.text.length > MAX_TEXT_LENGTH) return `text must not exceed ${MAX_TEXT_LENGTH} characters`;
  if (REMOTE_URL_PATTERN.test(body.text)) return "remote URLs are blocked by the loopback transport policy";
  return null;
}

function shortcutTaskBinding({ text, modelId, maxTokens, pqcProvider }) {
  if (typeof text !== "string" || !text.trim()) throw new TypeError("shortcut text is required");
  const task = {
    action: "shortcut.speak_response",
    input_hash: pqcProvider.hash(Buffer.from(text.trim(), "utf8")),
    model_id: modelId,
    max_tokens: maxTokens,
  };
  const taskDigest = pqcProvider.hash(Buffer.from(canonicalJson(task), "utf8"));
  return { task_id: `shortcut:${taskDigest.slice(0, 32)}`, task_digest: taskDigest, capability: "speak_response", scope: "speak_response" };
}

function authorizationDecision({ requestId, capability, scope = capability, gateAuthorization, evidenceEmitter }) {
  const expiry = Date.parse(gateAuthorization?.expires_at_utc || "");
  const valid = gateAuthorization?.signature_verified === true &&
    gateAuthorization.issuer === "gateone" &&
    gateAuthorization.decision === "ALLOW" &&
    gateAuthorization.capability === capability &&
    typeof gateAuthorization.authorization_id === "string" &&
    gateAuthorization.authorization_id.length > 0 &&
    typeof gateAuthorization.identity_id === "string" &&
    gateAuthorization.identity_id.length > 0 &&
    Array.isArray(gateAuthorization.scopes) &&
    gateAuthorization.scopes.includes(scope) &&
    Number.isFinite(expiry) && expiry > Date.now();
  const decision = valid ? "GATEONE_AUTHORIZED" : "ACCESS_DENIED";
  const eventId = `evidence-${crypto.randomUUID()}`;
  const core = {
    request_id: requestId,
    requested_action: capability,
    requested_scope: scope,
    decision,
    reason: valid ? "gateone_receipt_verified" : "gateone_receipt_missing_or_invalid",
    identity_id: valid ? gateAuthorization.identity_id : null,
    authorization_id: valid ? gateAuthorization.authorization_id : null,
    provenance_sequence: valid ? gateAuthorization.provenance_sequence : null,
    ui_state: valid ? "Authorization" : "AccessDENIED",
    override: false,
    policy_modified: false,
    user_alert: !valid,
    options: valid ? ["continue"] : ["request_owner_approval", "review_evidence", "cancel"],
    evidence_event_id: eventId,
    evidence_status: "SIGNED_SCAR_JSONL",
    hash_algorithm: HASH_ALGORITHM,
    signature_algorithm: SIGNATURE_ALGORITHM,
    network_accessed: false,
    verdict: { action: decision, algorithm: SIGNATURE_ALGORITHM, signature_status: "VERIFIED" },
  };
  if (typeof evidenceEmitter !== "function") {
    throw new TypeError("signed SCAR evidence emitter is required");
  }
  const evidence = evidenceEmitter({
    event_id: eventId,
    type: "authorization_decision",
    request_id: requestId,
    authorization: core,
    timestamp: new Date().toISOString(),
    network_accessed: false,
    external_network_accessed: false,
    network_scope: "none",
  });
  if (!evidence?.recorded || evidence.signature_status !== "VERIFIED" ||
      evidence.hash_algorithm !== HASH_ALGORITHM || evidence.signature_algorithm !== SIGNATURE_ALGORITHM) {
    throw evidenceError("Authorization decision could not be sealed in signed SCAR", "SCAR_EVIDENCE_NOT_SEALED");
  }
  return { ...core, evidence_hash: evidence.entry_hash };
}

function createShortcutRoute({
  executeInference, stateStore, logger, pqcProvider, evidenceKeyPair,
  evidencePath, evidenceEmitter: injectedEvidenceEmitter, circuit = new LocalCircuit(), governor = new SafetyGovernor(),
}) {
  const emitEvidence = injectedEvidenceEmitter || createEvidenceRecorder({ pqcProvider, evidenceKeyPair, filePath: evidencePath || evidenceFile() });
  return async (req, res) => {
    const validationError = validateRequest(req.body);
    if (validationError) return res.status(400).json({ error: "Validation failed", message: validationError, network_accessed: false });
    const requestId = crypto.randomUUID();
    const text = req.body.text.trim();
    const modelId = stateStore.selectedModel.id;
    const maxTokens = stateStore.state.maxTokens;
    const expectedTask = shortcutTaskBinding({ text, modelId, maxTokens, pqcProvider });
    if (req.body.task_id !== expectedTask.task_id ||
        req.body.task_digest !== expectedTask.task_digest ||
        req.body.capability !== expectedTask.capability) {
      return res.status(400).json({ error: "Task binding does not match the actual inference request", code: "TASK_ENVELOPE_BINDING_MISMATCH", execution_performed: false });
    }

    const authorization = authorizationDecision({
      requestId,
      capability: expectedTask.capability,
      scope: expectedTask.scope,
      gateAuthorization: req.parallelAuthorization,
      evidenceEmitter: emitEvidence,
    });
    if (authorization.decision !== "GATEONE_AUTHORIZED") {
      return res.status(403).json({
        request_id: requestId, status: "blocked", code: "GATEONE_AUTHORIZATION_REQUIRED",
        authorization, user_alert: true, execution_performed: false, network_accessed: false,
      });
    }
    const safety = governor.evaluate({
      capability: expectedTask.capability,
      consent: true,
      scopeMatch: true,
      circuitState: circuit.state,
      text,
    });
    if (safety.decision !== "allow") {
      return res.status(403).json({ request_id: requestId, status: "blocked", authorization, safety, user_alert: true, execution_performed: false, network_accessed: false });
    }
    if (typeof executeInference !== "function") {
      return res.status(503).json({
        request_id: requestId, status: "unavailable", code: "LOCAL_INFERENCE_NOT_CONFIGURED",
        execution_performed: false, network_accessed: false, external_network_accessed: false,
        authorization, safety,
      });
    }

    let inferenceCompleted = false;
    let evidenceRecorded = false;
    try {
      const response = await circuit.run(async () => {
        const output = await executeInference({ text, modelId, maxTokens });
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
        };
      });
      return res.json(response);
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
        request_id: requestId, status: "unavailable", code: error.code || "INFERENCE_ERROR",
        execution_performed: inferenceCompleted, evidence_recorded: evidenceRecorded,
        network_accessed: networkAccessed, external_network_accessed: false,
        network_scope: networkAccessed ? "loopback" : "none",
        circuit: { state: circuit.state }, authorization, safety,
        verdict: { action: "NOT_FINALIZED", algorithm: SIGNATURE_ALGORITHM, signature_status: "NOT_VERIFIED" },
      });
    }
  };
}

module.exports = {
  MAX_TEXT_LENGTH,
  LocalCircuit,
  authorizationDecision,
  createEvidenceRecorder,
  createShortcutRoute,
  shortcutTaskBinding,
  validateRequest,
};
