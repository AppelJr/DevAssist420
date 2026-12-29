"use strict";

const crypto = require("node:crypto");
const { ParallelLaneSemaphore, PIPELINE_REGISTRY } = require("./parallel12-control");
const { blake3 } = require("@noble/hashes/blake3.js");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const SENSITIVE_KEYS = new Set([
  "prompt", "completion", "response", "request", "messages", "message",
  "content", "embedding", "payload", "raw_payload", "api_key", "token",
  "secret", "authorization_header", "credential",
]);

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonical(value[key]);
    return out;
  }
  return value;
}

function stableJson(value) {
  return JSON.stringify(canonical(value));
}

function normalizeHashAlgorithm(algorithm) {
  const value = String(algorithm || "").toUpperCase().replaceAll("_", "-");
  if (value === "BLAKE3" || value === "BLAKE3-512") return "blake3-512";
  if (value === "SHA3-512") return "sha3-512";
  if (value === "SHA256" || value === "SHA-256") return "sha256";
  throw new Error("Unsupported audit hash profile: " + String(algorithm));
}

function digest(value, algorithm = "blake3-512") {
  const selected = normalizeHashAlgorithm(algorithm);
  const input = Buffer.from(stableJson(value), "utf8");
  if (selected === "blake3-512") {
    return Buffer.from(blake3(input, { dkLen: 64 })).toString("hex");
  }
  return crypto.createHash(selected).update(input).digest("hex");
}

function genesisFor(algorithm = "blake3-512") {
  return "0".repeat(normalizeHashAlgorithm(algorithm) === "sha256" ? 64 : 128);
}

function entryHashAlgorithm(body, fallbackAlgorithm) {
  const declared = body && body.integrity && body.integrity.algorithm;
  return normalizeHashAlgorithm(declared || fallbackAlgorithm);
}

function assertNoContent(value, pathName = "event") {
  if (!value || typeof value !== "object") return;
  for (const [key, child] of Object.entries(value)) {
    if (SENSITIVE_KEYS.has(key.toLowerCase())) {
      throw new Error(`Sensitive field prohibited in audit record: ${pathName}.${key}`);
    }
    if (child && typeof child === "object") assertNoContent(child, `${pathName}.${key}`);
  }
}

function safeFile(filePath) {
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
  try {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) throw new Error("Audit target must be a regular non-symlink file");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  return resolved;
}

function verifyChain(filePath, algorithm = "blake3-512") {
  const fallbackAlgorithm = normalizeHashAlgorithm(algorithm);
  const genesis = genesisFor(fallbackAlgorithm);
  if (!fs.existsSync(filePath)) return { valid: true, entries: 0, head_hash: genesis, errors: [] };
  let previous = genesis;
  let entries = 0;
  const errors = [];
  const raw = fs.readFileSync(filePath, "utf8");
  const lines = raw.split("\\n");
  if (lines.length && lines[lines.length - 1] !== "") {
    errors.push("incomplete trailing record");
    return { valid: false, entries, head_hash: previous, errors };
  }
  for (let index = 0; index < lines.length - 1; index += 1) {
    let entry;
    try { entry = JSON.parse(lines[index]); } catch { errors.push(`line ${index + 1}: invalid JSON`); break; }
    const { entry_hash: actual, ...body } = entry;
    let entryAlgorithm;
    try { entryAlgorithm = entryHashAlgorithm(body, fallbackAlgorithm); }
    catch (error) { errors.push("line " + (index + 1) + ": " + error.message); break; }
    if (body.prev_hash !== previous || actual !== digest(body, entryAlgorithm)) {
      errors.push(`line ${index + 1}: hash-chain mismatch`);
      break;
    }
    previous = actual;
    entries += 1;
  }
  return { valid: errors.length === 0, entries, head_hash: previous, errors };
}

function sleepSync(milliseconds) {
  const cell = new Int32Array(new SharedArrayBuffer(4))
  Atomics.wait(cell, 0, 0, milliseconds)
}

function staleLock(lockPath) {
  let stat
  try { stat = fs.statSync(lockPath) } catch { return false }
  let owner
  try { owner = JSON.parse(fs.readFileSync(path.join(lockPath, "owner.json"), "utf8")) }
  catch { return Date.now() - stat.mtimeMs > 10000 }
  if (!Number.isSafeInteger(owner.pid) || !Number.isSafeInteger(owner.acquired_at_ms)) {
    return Date.now() - stat.mtimeMs > 10000
  }
  if (Date.now() - owner.acquired_at_ms > 30000) return true
  try { process.kill(owner.pid, 0); return false }
  catch (error) { return error.code === "ESRCH" }
}

function acquireLock(lockPath, timeoutMs = 5000) {
  const token = crypto.randomUUID()
  const started = Date.now()
  while (Date.now() - started < timeoutMs) {
    try {
      fs.mkdirSync(lockPath, { mode: 0o700 })
      const ownerPath = path.join(lockPath, "owner.json")
      const fd = fs.openSync(ownerPath, "wx", 0o600)
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, token, acquired_at_ms: Date.now() }))
        fs.fsyncSync(fd)
      } finally { fs.closeSync(fd) }
      return token
    } catch (error) {
      if (error.code !== "EEXIST") {
        fs.rmSync(lockPath, { recursive: true, force: true })
        throw error
      }
      if (staleLock(lockPath)) {
        fs.rmSync(lockPath, { recursive: true, force: true })
        continue
      }
      sleepSync(10)
    }
  }
  throw new Error("Timed out waiting for audit ledger lock")
}
function releaseLock(lockPath, token) {
  try {
    const owner = JSON.parse(fs.readFileSync(path.join(lockPath, "owner.json"), "utf8"))
    if (owner.token === token) fs.rmSync(lockPath, { recursive: true, force: true })
  } catch (error) {
    if (error.code === "ENOENT") return
    throw error
  }
}

function appendChain(filePath, payload, algorithm = "blake3-512", prepare = null) {
  const target = safeFile(filePath)
  const selectedAlgorithm = normalizeHashAlgorithm(algorithm)
  const lockPath = `${target}.lock`
  const lockToken = acquireLock(lockPath)
  try {
    const state = verifyChain(target, selectedAlgorithm)
    if (!state.valid) throw new Error(`Existing audit chain is invalid: ${state.errors.join("; ")}`)
    const prepared = prepare ? prepare(payload, readEntries(target, selectedAlgorithm)) : payload
    const eventAlgorithm = entryHashAlgorithm(prepared, selectedAlgorithm)
    if (eventAlgorithm !== selectedAlgorithm) {
      throw new Error("New audit record hash profile does not match the selected ledger profile")
    }
    const body = { sequence: state.entries + 1, ...prepared, prev_hash: state.head_hash }
    assertNoContent(body)
    const entry = { ...body, entry_hash: digest(body, eventAlgorithm) }
    const line = Buffer.from(stableJson(entry) + "\\n", "utf8")
    const noFollow = fs.constants.O_NOFOLLOW || 0
    const fd = fs.openSync(target, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | noFollow, 0o600)
    try {
      const written = fs.writeSync(fd, line)
      if (written !== line.length) throw new Error("Short audit ledger write")
      fs.fsyncSync(fd)
    } finally { fs.closeSync(fd) }
    return entry
  } finally { releaseLock(lockPath, lockToken) }
}
function readEntries(filePath, algorithm = "blake3-512") {
  if (!fs.existsSync(filePath)) return [];
  const state = verifyChain(filePath, algorithm);
  if (!state.valid) throw new Error(`Audit chain verification failed: ${state.errors.join("; ")}`);
  return fs.readFileSync(filePath, "utf8").trim().split("\n").filter(Boolean).map((line) => JSON.parse(line));
}

const ULPA_LEGACY_GENESIS = "0".repeat(64);
const ULPA_LEGACY_SHA256_PROFILE = "ULPA-LEGACY-SHA256-UNVERSIONED-V0";
const ULPA_LEGACY_BLAKE3_PROFILE = "ULPA-LEGACY-BLAKE3-UNVERSIONED-V0";
const ULPA_BLAKE3_PROFILE = "ULPA-BLAKE3-256-V1";
const ULPA_GENESIS = Buffer.from(blake3(Buffer.from("ULPA-LEDGER-GENESIS/2", "utf8"), { dkLen: 32 })).toString("hex");

function ulpaDigest(body, profile) {
  const input = Buffer.from(stableJson(body), "utf8");
  if (profile === ULPA_LEGACY_SHA256_PROFILE) return crypto.createHash("sha256").update(input).digest("hex");
  if (profile === ULPA_LEGACY_BLAKE3_PROFILE || profile === ULPA_BLAKE3_PROFILE) {
    return Buffer.from(blake3(input, { dkLen: 32 })).toString("hex");
  }
  throw new Error("Unsupported ULPA hash profile: " + String(profile));
}

function ulpaProfileFor(entry) {
  const hasProfile = Object.prototype.hasOwnProperty.call(entry, "hash_profile");
  const hasAlgorithm = Object.prototype.hasOwnProperty.call(entry, "hash_algorithm");
  if (!hasProfile && !hasAlgorithm) return ULPA_LEGACY_SHA256_PROFILE;
  if (entry.hash_algorithm === "blake3" && !hasProfile) return ULPA_LEGACY_BLAKE3_PROFILE;
  if (entry.hash_algorithm === "blake3" && entry.hash_profile === ULPA_BLAKE3_PROFILE) return ULPA_BLAKE3_PROFILE;
  throw new Error("non-BLAKE3 or unknown application-ledger hash profile rejected");
}

function verifyUlpaChain(filePath) {
  if (!fs.existsSync(filePath)) return { valid: true, entries: 0, head_hash: ULPA_GENESIS, errors: [] };
  let previous = null;
  let entries = 0;
  let activeProfile = null;
  const errors = [];
  const ranks = {
    [ULPA_LEGACY_SHA256_PROFILE]: 0,
    [ULPA_LEGACY_BLAKE3_PROFILE]: 1,
    [ULPA_BLAKE3_PROFILE]: 2,
  };
  const lines = fs.readFileSync(filePath, "utf8").split("\\n");
  if (lines.length && lines[lines.length - 1] !== "") {
    errors.push("incomplete trailing record");
    return { valid: false, entries, head_hash: ULPA_GENESIS, errors };
  }
  for (let index = 0; index < lines.length - 1; index += 1) {
    let entry;
    try { entry = JSON.parse(lines[index]); }
    catch { errors.push(`line ${index + 1}: invalid JSON`); break; }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      errors.push(`line ${index + 1}: record is not an object`);
      break;
    }
    let profile;
    try { profile = ulpaProfileFor(entry); }
    catch (error) { errors.push(`line ${index + 1}: ${error.message}`); break; }
    if (activeProfile === null) {
      previous = profile === ULPA_LEGACY_SHA256_PROFILE ? ULPA_LEGACY_GENESIS : ULPA_GENESIS;
      activeProfile = profile;
    } else {
      if (ranks[profile] < ranks[activeProfile]) {
        errors.push(`line ${index + 1}: hash-profile downgrade rejected`);
        break;
      }
      activeProfile = profile;
    }
    const actual = entry.entry_hash;
    const prior = entry.prev_hash;
    const body = { ...entry };
    delete body.entry_hash;
    if (prior !== previous) {
      errors.push(`line ${index + 1}: previous hash mismatch`);
      break;
    }
    if (typeof actual !== "string" || actual !== ulpaDigest(body, profile)) {
      errors.push(`line ${index + 1}: entry hash mismatch`);
      break;
    }
    previous = actual;
    entries += 1;
  }
  if (previous === null) previous = ULPA_GENESIS;
  return { valid: errors.length === 0, entries, head_hash: previous, errors };
}

function appendUlpaChain(filePath, payload) {
  const target = safeFile(filePath);
  const lockPath = `${target}.lock`;
  const lockToken = acquireLock(lockPath);
  try {
    const state = verifyUlpaChain(target);
    if (!state.valid) throw new Error("Existing ULPA chain is invalid: " + state.errors.join("; "));
    if (["hash_algorithm", "hash_profile", "entry_hash", "prev_hash"].some((key) =>
      Object.prototype.hasOwnProperty.call(payload, key))) {
      throw new Error("ULPA event payload cannot override ledger integrity fields");
    }
    const body = {
      ...payload,
      hash_algorithm: "blake3",
      hash_profile: ULPA_BLAKE3_PROFILE,
      prev_hash: state.head_hash,
    };
    assertNoContent(body);
    const entry = { ...body, entry_hash: ulpaDigest(body, ULPA_BLAKE3_PROFILE) };
    const line = Buffer.from(stableJson(entry) + "\\n", "utf8");
    const noFollow = fs.constants.O_NOFOLLOW || 0;
    const fd = fs.openSync(target, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | noFollow, 0o600);
    try {
      const written = fs.writeSync(fd, line);
      if (written !== line.length) throw new Error("Short ULPA ledger write");
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    return entry;
  } finally {
    releaseLock(lockPath, lockToken);
  }
}

function readUlpaEntries(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const state = verifyUlpaChain(filePath);
  if (!state.valid) throw new Error("ULPA chain verification failed: " + state.errors.join("; "));
  return fs.readFileSync(filePath, "utf8").split("\\n").filter(Boolean).map((line) => JSON.parse(line));
}

function usdString(microunits) {
  if (!Number.isSafeInteger(microunits)) return null;
  return `$${(microunits / 1_000_000).toFixed(6)} USD`;
}

function controlErrorForSession(code, message) {
  const error = new Error(message);
  error.code = code;
  error.statusCode = code === "SESSION_CLOSED" || code === "SESSION_IDENTITY_MISMATCH" ? 403 : 503;
  return error;
}

function validSessionRef(value) {
  return typeof value === "string" && value.length <= 128 && (value.length >= 24 || /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)) && /^[A-Za-z0-9._:-]+$/.test(value)
}

function cookieValue(header, name) {
  if (typeof header !== "string") return null
  for (const item of header.split(";")) {
    const index = item.indexOf("=")
    if (index < 0) continue
    if (item.slice(0, index).trim() === name) return item.slice(index + 1).trim()
  }
  return null
}

function appendSessionCookie(res, sessionRef, secure) {
  if (!res || typeof res.setHeader !== "function") return
  const cookie = `sovereignty_session=${sessionRef}; Path=/; HttpOnly; SameSite=Strict; Max-Age=2592000${secure ? "; Secure" : ""}`
  const existing = typeof res.getHeader === "function" ? res.getHeader("Set-Cookie") : null
  const values = Array.isArray(existing) ? existing : existing ? [existing] : []
  res.setHeader("Set-Cookie", [...values, cookie])
}
class AuditRuntime {
  constructor({
    scarPath = process.env.DEVASSIST_SCAR_PATH || path.join(os.homedir(), "Admin", "On Device Memory Storage", "audit", "devassist-scar.jsonl"),
    ulpaPath = process.env.DEVASSIST_ULPA_PATH || path.join(os.homedir(), "Admin", "On Device Memory Storage", "audit", "ulpa-invocations.jsonl"),
    pipelineRegistry = PIPELINE_REGISTRY,
  } = {}) {
    this.scarPath = safeFile(scarPath);
    this.ulpaPath = safeFile(ulpaPath);
    this.parallelLanes = new ParallelLaneSemaphore({ storageDir: path.join(path.dirname(this.scarPath), "parallel12-lanes"), pipelineRegistry });
  }

  beginTurn(req, res = null) {
    const headerRef = req.headers?.["x-sovereignty-session"];
    const cookieRef = cookieValue(req.headers?.cookie, "sovereignty_session");
    const candidate = [req.sessionID, req.session?.id, headerRef, cookieRef].find(validSessionRef);
    const sessionRef = candidate || crypto.randomUUID();
    if (!candidate) {
      const secure = Boolean(req.secure || req.headers?.["x-forwarded-proto"] === "https");
      appendSessionCookie(res, sessionRef, secure);
    }
    const context = {
      session_ref: sessionRef,
      turn_ref: crypto.randomUUID(),
      turn_sequence: null,
      request_id: crypto.randomUUID(),
      started_at: new Date().toISOString(),
    };
    try {
      context.scar_start = appendChain(this.scarPath, {
        event_type: "TURN_STARTED",
        observed_at: context.started_at,
        session_ref: context.session_ref,
        turn_ref: context.turn_ref,
        request_id: context.request_id,
        who: "UNVERIFIED_REQUEST_PRINCIPAL",
        what: "HTTP_IO_TURN_STARTED",
        where: req.path || req.url || "unknown",
        why: "session evidence capture",
        how: req.method || "unknown",
        authorization: context.authorization_verified
          ? context.authorization_decision
          : "NOT_EVALUATED",
        authorization_event_hash: context.authorization_event_hash || null,
        memory_loaded: "UNVERIFIED",
        network_accessed: false,
        files_changed: [],
        result: "STARTED",
        identity: { creator_id: context.identity_id || "UNVERIFIED" },
        provenance: { source: "DevAssist420 HTTP middleware", process: `pid:${process.pid}` },
        integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
      }, "blake3-512", (payload, entries) => {
        const previous = entries
          .filter((entry) => entry.session_ref === sessionRef && Number.isSafeInteger(entry.turn_sequence))
          .reduce((max, entry) => Math.max(max, entry.turn_sequence), 0);
        const turnSequence = previous + 1;
        context.turn_sequence = turnSequence;
        return { ...payload, turn_sequence: turnSequence };
      });
    } catch (error) {
      context.scar_start_error = error.message;
    }
    return context;
  }
  completeTurn(context, req, res) {
    try {
      return appendChain(this.scarPath, {
        event_type: "TURN_COMPLETED",
        observed_at: new Date().toISOString(),
        session_ref: context.session_ref,
        turn_ref: context.turn_ref,
        turn_sequence: context.turn_sequence,
        request_id: context.request_id,
        who: context.identity_id || "UNVERIFIED_REQUEST_PRINCIPAL",
        what: "HTTP_IO_TURN_COMPLETED",
        where: req.path || req.url || "unknown",
        why: "session evidence capture",
        how: req.method || "unknown",
        authorization: "NOT_ASSERTED_BY_AUDIT_LAYER",
        memory_loaded: "UNVERIFIED",
        network_accessed: Boolean(req.socket && !req.socket.remoteAddress?.startsWith("127.")),
        files_changed: [],
        result: { http_status: res.statusCode, scar_start_recorded: Boolean(context.scar_start) },
        identity: { creator_id: "UNVERIFIED" },
        provenance: { source: "DevAssist420 HTTP middleware", process: `pid:${process.pid}` },
        integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
      });
    } catch (error) {
      return { recorded: false, error: error.message };
    }
  }

  _ensureSessionSignedIn(context, authorization) {
    const sessionRef = context?.session_ref;
    const identityId = authorization?.identity_id;
    if (!validSessionRef(sessionRef) || typeof identityId !== "string" || !identityId.trim()) {
      throw controlErrorForSession("SESSION_BINDING_REQUIRED", "Verified identity and session reference are required");
    }
    const lifecycle = readEntries(this.scarPath).filter((event) =>
      event.session_ref === sessionRef &&
      (event.event_type === "SESSION_SIGNED_IN" || event.event_type === "SESSION_SIGNED_OUT")
    );
    const last = lifecycle[lifecycle.length - 1];
    if (last?.event_type === "SESSION_SIGNED_OUT") {
      throw controlErrorForSession("SESSION_CLOSED", "This session has signed out and cannot be reused");
    }
    if (last?.event_type === "SESSION_SIGNED_IN") {
      if (last.identity?.principal_id !== identityId) {
        throw controlErrorForSession("SESSION_IDENTITY_MISMATCH", "Session identity cannot change after sign-in");
      }
      return;
    }
    appendChain(this.scarPath, {
      event_type: "SESSION_SIGNED_IN",
      observed_at: new Date().toISOString(),
      session_ref: sessionRef,
      who: identityId,
      what: "GATEONE_VERIFIED_SESSION_SIGN_IN",
      where: "DevAssist420 authorization boundary",
      why: "first verified task-bound GateOne receipt for this session",
      how: "ML-DSA-87 receipt verification",
      identity: { principal_id: identityId },
      authorization_binding: {
        authority: "GateOne",
        authorization_id: authorization.authorization_id || null,
        task_id: authorization.task_id || null,
        task_digest: authorization.task_digest || null,
        pipeline_id: authorization.pipeline_id || null,
        signature_verified: true,
      },
      result: "SIGNED_IN",
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
    });
  }

  signOut(context) {
    const sessionRef = context?.session_ref;
    if (!validSessionRef(sessionRef)) {
      throw controlErrorForSession("SESSION_REFERENCE_INVALID", "A valid session reference is required for sign-out");
    }
    const lifecycle = readEntries(this.scarPath).filter((event) =>
      event.session_ref === sessionRef &&
      (event.event_type === "SESSION_SIGNED_IN" || event.event_type === "SESSION_SIGNED_OUT")
    );
    const last = lifecycle[lifecycle.length - 1];
    if (last?.event_type !== "SESSION_SIGNED_IN") {
      appendChain(this.scarPath, {
        event_type: "SESSION_SIGN_OUT_DENIED",
        observed_at: new Date().toISOString(),
        session_ref: sessionRef,
        who: "UNVERIFIED",
        what: "SESSION_SIGN_OUT_ATTEMPT",
        where: "DevAssist420 session endpoint",
        why: "no active authenticated session",
        how: "owner sign-out request",
        result: "DENIED_NO_ACTIVE_SESSION",
        integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
      });
      return { signed_out: false, session_ref: sessionRef };
    }
    const identityId = last.identity?.principal_id || "UNVERIFIED";
    const entry = appendChain(this.scarPath, {
      event_type: "SESSION_SIGNED_OUT",
      observed_at: new Date().toISOString(),
      session_ref: sessionRef,
      who: identityId,
      what: "AUTHENTICATED_SESSION_SIGN_OUT",
      where: "DevAssist420 session endpoint",
      why: "owner requested session closure",
      how: "explicit sign-out request",
      identity: { principal_id: identityId },
      authorization_binding: {
        authority: "GateOne",
        authorization_id: last.authorization_binding?.authorization_id || null,
        prior_task_id: last.authorization_binding?.task_id || null,
      },
      result: "SIGNED_OUT",
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
    });
    return { signed_out: true, session_ref: sessionRef, identity_id: identityId, event_hash: entry.entry_hash };
  }

  acquireParallelLane(context, { invocationRef, provider, model } = {}) {
    if (context?.authorization_verified !== true ||
        !context.authorization_id || !context.task_id || !context.identity_id) {
      throw controlErrorForSession("PARALLEL_AUTHORIZATION_REQUIRED", "Verified task-bound authorization is required before lane acquisition");
    }
    const lease = this.parallelLanes.acquire({
      sessionRef: context.session_ref,
      taskId: context.task_id,
      invocationRef,
      authorizationId: context.authorization_id,
      pipelineId: context.pipeline_id,
    });
    try {
      appendChain(this.scarPath, {
        event_type: "PARALLEL_LANE_ACQUIRED",
        observed_at: new Date().toISOString(),
        session_ref: context.session_ref,
        turn_ref: context.turn_ref,
        turn_sequence: context.turn_sequence,
        identity: { principal_id: context.identity_id },
        authorization_binding: { authorization_id: context.authorization_id, task_id: context.task_id, task_digest: context.task_digest },
        invocation_ref: invocationRef,
        pipeline_id: context.pipeline_id,
        provider,
        model,
        lane_slot: lease.slot,
        max_active_lanes: 12,
        registered_pipeline_slots: 60,
        result: "ACQUIRED",
        integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
      });
    } catch (error) {
      lease.release();
      throw error;
    }
    let released = false;
    return {
      slot: lease.slot,
      release: () => {
        if (released) return;
        let evidenceError = null;
        try {
          appendChain(this.scarPath, {
            event_type: "PARALLEL_LANE_RELEASED",
            observed_at: new Date().toISOString(),
            session_ref: context.session_ref,
            turn_ref: context.turn_ref,
            turn_sequence: context.turn_sequence,
            identity: { principal_id: context.identity_id },
            authorization_binding: { authorization_id: context.authorization_id, task_id: context.task_id },
            invocation_ref: invocationRef,
            pipeline_id: context.pipeline_id,
            provider,
            model,
            lane_slot: lease.slot,
            max_active_lanes: 12,
            result: "RELEASED",
            integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
          });
        } catch (error) {
          evidenceError = error;
        }
        try { lease.release(); } catch (error) { evidenceError = evidenceError || error; }
        released = true;
        if (evidenceError) {
          evidenceError.code = evidenceError.code || "PARALLEL_LANE_RELEASE_EVIDENCE_FAILED";
          evidenceError.statusCode = 503;
          throw evidenceError;
        }
      },
    };
  }

  _sessionLifecycleReport(scarEntries) {
    const lifecycle = scarEntries.filter((event) =>
      event.event_type === "SESSION_SIGNED_IN" ||
      event.event_type === "SESSION_SIGNED_OUT" ||
      event.event_type === "SESSION_SIGN_OUT_DENIED"
    );
    const latest = new Map();
    for (const event of lifecycle) {
      if (event.event_type === "SESSION_SIGN_OUT_DENIED") continue;
      latest.set(event.session_ref, event.event_type);
    }
    return {
      sign_in_count: lifecycle.filter((event) => event.event_type === "SESSION_SIGNED_IN").length,
      sign_out_count: lifecycle.filter((event) => event.event_type === "SESSION_SIGNED_OUT").length,
      denied_sign_out_count: lifecycle.filter((event) => event.event_type === "SESSION_SIGN_OUT_DENIED").length,
      active_session_count: [...latest.values()].filter((eventType) => eventType === "SESSION_SIGNED_IN").length,
    };
  }

  recordDenial(context, denial = {}) {
    if (!context?.scar_start || typeof context.scar_start.entry_hash !== "string") {
      const error = new Error("SCAR turn evidence is required before recording an authorization denial");
      error.code = "SCAR_DENIAL_EVIDENCE_UNAVAILABLE";
      error.statusCode = 503;
      throw error;
    }
    return appendChain(this.scarPath, {
      event_type: "GATEONE_AUTHORIZATION_DENIED",
      observed_at: new Date().toISOString(),
      session_ref: context.session_ref,
      turn_ref: context.turn_ref,
      turn_sequence: Number.isSafeInteger(context.turn_sequence) ? context.turn_sequence : null,
      who: "UNVERIFIED_REQUEST_PRINCIPAL",
      what: "TASK_AUTHORIZATION_DENIED",
      where: denial.request_path || "unknown",
      why: denial.code || "UNSPECIFIED_GATEONE_DENIAL",
      how: "GateOne task-envelope and receipt verification",
      authority_boundary: "GateOne",
      claimed_identity_id: denial.claimed_identity_id || null,
      claimed_task_id: denial.task_id || null,
      claimed_task_digest: denial.task_digest || null,
      claimed_capability_id: denial.capability_id || null,
      claimed_pipeline_id: denial.pipeline_id || null,
      denial_status_code: Number.isSafeInteger(denial.status) ? denial.status : null,
      execution_performed: false,
      network_accessed: false,
      files_changed: [],
      result: "DENIED",
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
    });
  }

  recordAuthorization(context, authorization, safety) {
    const signatureVerified = authorization?.signature_verified === true;
    const decision = authorization?.decision || "UNVERIFIED";
    if (!signatureVerified) throw controlErrorForSession("GATEONE_SIGNATURE_NOT_VERIFIED", "GateOne receipt signature must be verified before session sign-in");
    this._ensureSessionSignedIn(context, authorization);
    const entry = appendChain(this.scarPath, {
      event_type: "GATEONE_RECEIPT_VERIFIED",
      observed_at: new Date().toISOString(),
      session_ref: context?.session_ref || "UNRESOLVED",
      turn_ref: context?.turn_ref || "UNRESOLVED",
      turn_sequence: Number.isSafeInteger(context?.turn_sequence) ? context.turn_sequence : null,
      identity: { principal_id: authorization?.identity_id || "UNVERIFIED" },
      authorization: {
        authority: "GateOne",
        decision,
        verification_status: signatureVerified ? "VERIFIED_BY_GATEONE" : "UNVERIFIED",
        authorization_id: authorization?.authorization_id || null,
        task_id: authorization?.task_id || null,
        task_digest: authorization?.task_digest || null,
        pipeline_id: authorization?.pipeline_id || null,
        capability_id: authorization?.capability_id || authorization?.capability || null,
        scopes: Array.isArray(authorization?.scopes) ? authorization.scopes : [],
        hash_algorithm: authorization?.hash_algorithm || "BLAKE3-512",
        signature_algorithm: authorization?.signature_algorithm || "ML-DSA-87",
        signature_verified: signatureVerified
      },
      provenance: { source: "DevAssist420 GateOne receipt middleware", process: `pid:${process.pid}` },
      result: {
        safety_decision: safety?.decision || "NOT_EVALUATED",
        capability: authorization?.requested_action || authorization?.capability || "UNRESOLVED"
      },
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" }
    });
    if (context) {
      context.identity_id = authorization?.identity_id || null;
      context.authorization_decision = decision;
      context.authorization_verified = signatureVerified;
      context.authorization_event_hash = entry.entry_hash;
      context.authorization_id = authorization?.authorization_id || null;
      context.task_id = authorization?.task_id || null;
      context.task_digest = authorization?.task_digest || null;
      context.capability_id = authorization?.capability_id || authorization?.capability || null;
      context.scopes = Array.isArray(authorization?.scopes) ? [...authorization.scopes] : [];
      context.pipeline_id = authorization?.pipeline_id || null;
    }
    return entry;
  }
  beginInvocation(context, { invocationRef = crypto.randomUUID(), provider, model } = {}) {
    return appendChain(this.scarPath, {
      event_type: "PROVIDER_INVOCATION_STARTED",
      observed_at: new Date().toISOString(),
      session_ref: context?.session_ref || "UNRESOLVED",
      turn_ref: context?.turn_ref || "UNRESOLVED",
      turn_sequence: Number.isSafeInteger(context?.turn_sequence) ? context.turn_sequence : null,
      invocation_ref: invocationRef,
      provider: typeof provider === "string" && provider ? provider : "UNRESOLVED",
      model: typeof model === "string" && model ? model : "UNRESOLVED",
      identity: { creator_id: context?.identity_id || "UNVERIFIED" },
      authorization: {
        decision: context?.authorization_decision || "NOT_EVALUATED",
        verification_status: context?.authorization_verified ? "VERIFIED_BY_GATEONE" : "UNVERIFIED",
        event_hash: context?.authorization_event_hash || null
      },
      provenance: { source: "DevAssist420 provider adapter boundary", process: `pid:${process.pid}` },
      result: { invocation_status: "STARTED" },
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
    });
  }

  recordInvocation({ context, invocationRef = crypto.randomUUID(), provider, model, inputTokens = null, outputTokens = null, costUsdMicrounits = null, status, billingEvidenceRef = null, evidenceRef = null }) {
    const event = {
      schema_version: "ulpa.event/1.1",
      event_type: "PROVIDER_INVOCATION",
      observed_at: new Date().toISOString(),
      event_id: crypto.randomUUID(),
      invocation_ref: invocationRef,
      question_ref: crypto.randomUUID(),
      session_ref: context?.session_ref || "UNRESOLVED",
      turn_ref: context?.turn_ref || "UNRESOLVED",
      turn_sequence: Number.isSafeInteger(context?.turn_sequence) ? context.turn_sequence : null,
      provider: typeof provider === "string" && provider ? provider : "UNRESOLVED",
      model: typeof model === "string" && model ? model : "UNRESOLVED",
      invocation_status: status === "FAIL" ? "FAIL" : "PASS",
      evidence_status: "UNVERIFIABLE",
      input_tokens: evidenceRef && Number.isSafeInteger(inputTokens) && inputTokens >= 0 ? inputTokens : null,
      output_tokens: evidenceRef && Number.isSafeInteger(outputTokens) && outputTokens >= 0 ? outputTokens : null,
      cost_microunits: billingEvidenceRef && evidenceRef && Number.isSafeInteger(costUsdMicrounits) && costUsdMicrounits >= 0 ? costUsdMicrounits : null,
      currency: "USD",
      billing_status: billingEvidenceRef && evidenceRef && Number.isSafeInteger(costUsdMicrounits) ? "PENDING" : "UNVERIFIABLE",
      billing_evidence_kind: billingEvidenceRef && evidenceRef && Number.isSafeInteger(costUsdMicrounits) ? "PROVIDER_BILLING_EXPORT" : null,
      billing_evidence_ref: billingEvidenceRef && evidenceRef && Number.isSafeInteger(costUsdMicrounits) ? billingEvidenceRef : null,
      evidence_ref: evidenceRef,
      measurement_source: "DevAssist420 provider adapter boundary",
    };
    const ulpa = appendUlpaChain(this.ulpaPath, event);
    const scar = appendChain(this.scarPath, {
      event_type: "ULPA_INVOCATION_RECORDED",
      observed_at: event.observed_at,
      session_ref: event.session_ref,
      turn_ref: event.turn_ref,
      turn_sequence: event.turn_sequence,
      invocation_ref: event.invocation_ref,
      ulpa_entry_hash: ulpa.entry_hash,
      identity: { creator_id: context?.identity_id || "UNVERIFIED" },
      authorization: {
        decision: context?.authorization_decision || "NOT_EVALUATED",
        verification_status: context?.authorization_verified ? "VERIFIED_BY_GATEONE" : "UNVERIFIED",
        event_hash: context?.authorization_event_hash || null
      },
      provenance: { source: "DevAssist420 provider adapter boundary", process: `pid:${process.pid}` },
      result: { invocation_status: event.invocation_status, evidence_status: event.evidence_status, billing_status: event.billing_status },
      integrity: { algorithm: "BLAKE3-512", chain_status: "HASH_CHAINED", signer_status: "NOT_CONFIGURED" },
    });
    return { ulpa, scar };
  }

  report() {
    const scarState = verifyChain(this.scarPath);
    const ulpaState = verifyUlpaChain(this.ulpaPath);
    const invocations = readUlpaEntries(this.ulpaPath);
    const scarEntries = readEntries(this.scarPath);
    const recordedRefs = new Set(invocations.map((event) => event.invocation_ref));
    const pendingRefs = [...new Set(scarEntries.filter((event) => event.event_type === "PROVIDER_INVOCATION_STARTED").map((event) => event.invocation_ref))].filter((ref) => !recordedRefs.has(ref));
    const verified = invocations.filter((event) => event.evidence_status === "VERIFIED" && event.billing_status === "VERIFIED" && Number.isSafeInteger(event.cost_microunits));
    const totalInvocationCount = invocations.length + pendingRefs.length;
    const unknown = totalInvocationCount - verified.length;
    const total = verified.reduce((sum, event) => sum + event.cost_microunits, 0);
    const turns = new Map();
    const turnKey = (sessionRef, turnRef) => JSON.stringify([sessionRef, turnRef]);
    for (const event of scarEntries) {
      if (!event.session_ref || !event.turn_ref) continue;
      const key = turnKey(event.session_ref, event.turn_ref);
      if (!turns.has(key)) {
        turns.set(key, {
          session_ref: event.session_ref,
          turn_ref: event.turn_ref,
          turn_sequence: event.turn_sequence,
          started_at: null,
          completed_at: null,
          invocation_refs: [],
          pending_invocation_refs: [],
          invocations: [],
        });
      }
      const turn = turns.get(key);
      if (event.event_type === "TURN_STARTED") turn.started_at = event.observed_at;
      if (event.event_type === "TURN_COMPLETED") turn.completed_at = event.observed_at;
      if (event.event_type === "PROVIDER_INVOCATION_STARTED" && pendingRefs.includes(event.invocation_ref)) {
        turn.pending_invocation_refs.push(event.invocation_ref);
      }
    }
    for (const event of invocations) {
      const key = turnKey(event.session_ref || "UNRESOLVED", event.turn_ref || "UNRESOLVED");
      if (!turns.has(key)) {
        turns.set(key, {
          session_ref: event.session_ref || "UNRESOLVED",
          turn_ref: event.turn_ref || "UNRESOLVED",
          turn_sequence: event.turn_sequence,
          started_at: null,
          completed_at: null,
          invocation_refs: [],
          pending_invocation_refs: [],
          invocations: [],
        });
      }
      const turn = turns.get(key);
      turn.invocation_refs.push(event.invocation_ref);
      turn.invocations.push({
        invocation_ref: event.invocation_ref,
        provider: event.provider,
        model: event.model,
        invocation_status: event.invocation_status,
        evidence_status: event.evidence_status,
        billing_status: event.billing_status,
        cost_microunits: event.billing_status === "VERIFIED" && Number.isSafeInteger(event.cost_microunits)
          ? event.cost_microunits : null,
        cost_usd: event.billing_status === "VERIFIED" && Number.isSafeInteger(event.cost_microunits)
          ? usdString(event.cost_microunits) : null,
      });
    }
    const turnReports = [...turns.values()].map((turn) => {
      const hasPending = turn.pending_invocation_refs.length > 0;
      const hasInvocation = turn.invocations.length > 0;
      const allBillingVerified = hasInvocation && !hasPending && turn.invocations.every((item) =>
        item.billing_status === "VERIFIED" && Number.isSafeInteger(item.cost_microunits)
      );
      const allEvidenceVerified = hasInvocation && turn.invocations.every((item) => item.evidence_status === "VERIFIED");
      const allInvocationPass = hasInvocation && turn.invocations.every((item) => item.invocation_status === "PASS");
      const failed = turn.invocations.some((item) => item.invocation_status === "FAIL");
      const quarantined = turn.invocations.some((item) => item.invocation_status === "QUARANTINE");
      const status = !turn.completed_at ? "INCOMPLETE"
        : hasPending ? "PENDING"
        : !hasInvocation ? "NOT_APPLICABLE"
        : failed ? "FAIL"
        : quarantined ? "QUARANTINE"
        : allBillingVerified && allEvidenceVerified && allInvocationPass ? "VERIFIED" : "UNVERIFIABLE";
      const turnCost = allBillingVerified
        ? turn.invocations.reduce((sum, item) => sum + item.cost_microunits, 0)
        : null;
      return {
        ...turn,
        invocation_count: turn.invocations.length + turn.pending_invocation_refs.length,
        billing_status: !hasInvocation && !hasPending ? "NOT_APPLICABLE"
          : hasPending ? "PENDING"
          : allBillingVerified ? "VERIFIED" : "UNVERIFIABLE",
        cost_usd: turnCost === null ? null : usdString(turnCost),
        status,
      };
    }).sort((a, b) => String(a.session_ref).localeCompare(String(b.session_ref))
      || (a.turn_sequence || 0) - (b.turn_sequence || 0));
    const sessionCount = new Set(turnReports.map((turn) => turn.session_ref)).size;
    return {
      reporting_currency: "USD",
      turn_count: turnReports.length,
      session_count: sessionCount,
      turn_reports: turnReports,
      invocation_count: totalInvocationCount,
      completed_invocation_count: invocations.length,
      pending_invocation_count: pendingRefs.length,
      verified_billing_count: verified.length,
      unverified_or_pending_count: unknown,
      verified_cost_usd_microunits: totalInvocationCount > 0 && unknown === 0 ? total : null,
      verified_cost_usd: totalInvocationCount > 0 && unknown === 0 ? usdString(total) : null,
      known_verified_subtotal_usd: verified.length ? usdString(total) : null,
      total_cost_status: totalInvocationCount === 0 ? "NOT_APPLICABLE" : unknown === 0 ? "VERIFIED" : "INCOMPLETE",
      scar: scarState,
      ulpa: ulpaState,
      signature_status: "NOT_CONFIGURED",
      session_lifecycle: this._sessionLifecycleReport(scarEntries),
      parallel_control: this.parallelLanes.report(),
      note: "Hash-chain integrity is not signer authenticity. Unknown billing is never reported as zero.",
    };
  }

  scarEntries() { return readEntries(this.scarPath); }
  ulpaEntries() { return readUlpaEntries(this.ulpaPath); }
  parallelStatus() { return this.parallelLanes.report(); }
}

module.exports = { AuditRuntime, appendChain, verifyChain, readEntries, appendUlpaChain, verifyUlpaChain, readUlpaEntries, ULPA_GENESIS, usdString, genesisFor, digest };
