"use strict";

const verifiedAuthorizationClaims = new WeakSet();

function markVerifiedAuthorization(claims) {
  if (!claims || typeof claims !== "object" || claims.signature_verified !== true) {
    throw new TypeError("only cryptographically verified GateOne claims can be marked");
  }
  verifiedAuthorizationClaims.add(claims);
  return claims;
}

function isVerifiedAuthorization(claims) {
  return Boolean(claims && typeof claims === "object" && verifiedAuthorizationClaims.has(claims));
}

const GATEONE_METADATA_KEYS = new Set([
  "task_id", "task_digest", "capability_id", "capability",
  "target", "intent", "scope", "task_envelope", "task_payload", "gateone_receipt",
]);

function normalizeJson(value) {
  if (Array.isArray(value)) return value.map(normalizeJson);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, normalizeJson(value[key])]));
  }
  return value;
}

function sameJson(left, right) {
  return JSON.stringify(normalizeJson(left)) === JSON.stringify(normalizeJson(right));
}

function validTaskDigest(value) {
  if (typeof value !== "string" || value.length !== 128) return false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (!((code >= 48 && code <= 57) || (code >= 97 && code <= 102))) return false;
  }
  return true;
}

function deny(req, res, status, code, recordDenial) {
  if (typeof recordDenial === "function") {
    try {
      recordDenial(req, { status, code });
    } catch {
      return res.status(503).json({
        error: "Authorization denial evidence unavailable",
        code: "SCAR_DENIAL_EVIDENCE_FAILED",
        execution_performed: false,
        network_accessed: false,
      });
    }
  }
  return res.status(status).json({
    error: "Parallel execution denied",
    code,
    execution_performed: false,
    network_accessed: false,
  });
}

function sameStringSet(left, right) {
  if (!Array.isArray(left) || !Array.isArray(right)) return false;
  const a = [...new Set(left)].sort();
  const b = [...new Set(right)].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

/**
 * Verify the GateOne v2 receipt through the configured GateOne verifier.
 * This middleware never mints authority and never trusts caller-supplied claims.
 */
function createParallelGateMiddleware({ verifyReceipt, recordDenial, clock = () => Date.now() } = {}) {
  if (typeof verifyReceipt !== "function") {
    throw new TypeError("a cryptographic GateOne receipt verifier is required");
  }
  if (typeof clock !== "function") throw new TypeError("clock must be a function");

  return async function parallelGateAuthorization(req, res, next) {
    const body = req.body;
    const taskEnvelope = body && body.task_envelope;
    const taskPayload = body && body.task_payload;
    const taskId = body && body.task_id;
    const taskDigest = body && body.task_digest;
    const capabilityId = body && body.capability_id;
    const capabilityName = body && body.capability;
    const target = body && body.target;
    const intent = body && body.intent;
    const scope = body && body.scope;
    const receipt = body && body.gateone_receipt;

    if (!taskEnvelope || typeof taskEnvelope !== "object" || Array.isArray(taskEnvelope) ||
        !taskPayload || typeof taskPayload !== "object" || Array.isArray(taskPayload) ||
        !taskPayload.input || typeof taskPayload.input !== "object" || Array.isArray(taskPayload.input) ||
        typeof taskId !== "string" || !taskId.trim() ||
        !validTaskDigest(taskDigest) ||
        typeof capabilityId !== "string" || !capabilityId.trim() ||
        typeof capabilityName !== "string" || !capabilityName.trim() ||
        typeof target !== "string" || !target.trim() ||
        typeof intent !== "string" || !intent.trim() ||
        typeof scope !== "string" || !scope.trim() ||
        taskEnvelope.schema_version !== "sovereignty.genesis.task-envelope.v3" ||
        taskEnvelope.hash_algorithm !== "BLAKE3-512" ||
        taskEnvelope.signature_algorithm !== "ML-DSA-87" ||
        typeof taskEnvelope.actor !== "string" || !taskEnvelope.actor.trim() ||
        taskEnvelope.envelope_id !== taskId ||
        taskEnvelope.digest !== taskDigest ||
        taskEnvelope.target !== target ||
        taskEnvelope.intent !== intent ||
        taskPayload.operation !== intent ||
        taskPayload.target !== target ||
        taskPayload.capability_id !== capabilityId ||
        taskPayload.capability !== capabilityName ||
        taskPayload.scope !== scope ||
        !sameJson(taskPayload.input, Object.fromEntries(Object.entries(body).filter(([key]) => !GATEONE_METADATA_KEYS.has(key)))) ||
        !taskEnvelope.constraints ||
        !Array.isArray(taskEnvelope.constraints.scope) ||
        !taskEnvelope.constraints.scope.includes(scope)) {
      return deny(req, res, 400, "TASK_ENVELOPE_BINDING_REQUIRED", recordDenial);
    }
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      return deny(req, res, 403, "GATE_AUTHORIZATION_REQUIRED", recordDenial);
    }

    let claims;
    try {
      claims = await verifyReceipt(receipt, {
        task_envelope: taskEnvelope,
        task_payload: taskPayload,
        expected_task_id: taskId,
        expected_task_digest: taskDigest,
        expected_capability_id: capabilityId,
        expected_audience: "devassist420",
      });
    } catch (error) {
      const code = typeof error?.code === "string" ? error.code : "GATEONE_VERIFIER_UNAVAILABLE";
      const unavailable = new Set([
        "GATEONE_VERIFIER_NOT_CONFIGURED",
        "GATEONE_TRUST_STORE_UNAVAILABLE",
        "GATEONE_VERIFIER_UNAVAILABLE",
      ]);
      return deny(req, res, unavailable.has(code) ? 503 : 403, code, recordDenial);
    }

    const expiry = Date.parse(claims?.expires_at_utc);
    if (!claims || claims.signature_verified !== true ||
        claims.hash_algorithm !== "BLAKE3-512" ||
        claims.signature_algorithm !== "ML-DSA-87" ||
        claims.issuer !== "gateone" ||
        claims.decision !== "ALLOW" ||
        claims.task_id !== taskId ||
        claims.task_digest !== taskDigest ||
        claims.capability !== capabilityId ||
        claims.identity_id !== taskEnvelope.actor ||
        typeof claims.authorization_id !== "string" ||
        !claims.authorization_id ||
        !Number.isSafeInteger(claims.provenance_sequence) ||
        claims.provenance_sequence < 0 ||
        !Array.isArray(claims.scopes) ||
        !sameStringSet(claims.scopes, taskEnvelope.constraints.scope) ||
        !claims.scopes.includes(scope) ||
        !Number.isFinite(expiry) || expiry <= clock()) {
      return deny(req, res, 403, "GATEONE_RECEIPT_BINDING_INVALID", recordDenial);
    }

    req.parallelTaskId = taskId;
    req.parallelTaskDigest = taskDigest;
    req.parallelCapabilityId = capabilityId;
    req.parallelCapability = capabilityName;
    req.parallelTarget = target;
    req.parallelIntent = intent;
    req.parallelScope = scope;
    req.parallelTaskEnvelope = taskEnvelope;
    req.parallelTaskPayload = taskPayload;
    markVerifiedAuthorization(claims);
    req.parallelAuthorizationId = claims.authorization_id;
    req.parallelAuthorization = claims;
    req.sovereigntyIdentity = { id: claims.identity_id };
    return next();
  };
}

/** Express entry point. Missing verifier configuration fails closed. */
function requireParallelGateAuthorization(req, res, next) {
  const verifier = req.app && req.app.locals && req.app.locals.verifyGateOneReceipt;
  const recordDenial = (request, denial) => {
    const recorder = request.app?.locals?.recordGateOneDenial;
    if (typeof recorder !== "function") throw new Error("SCAR denial recorder is not configured");
    return recorder(request, denial);
  };
  if (typeof verifier !== "function") {
    return deny(req, res, 503, "GATEONE_VERIFIER_NOT_CONFIGURED", recordDenial);
  }
  return createParallelGateMiddleware({ verifyReceipt: verifier, recordDenial })(req, res, next);
}

module.exports = {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  markVerifiedAuthorization,
  isVerifiedAuthorization,
  validTaskDigest,
};
