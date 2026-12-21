"use strict";

const BLAKE3_512 = /^(?:blake3-512:)?[0-9a-f]{128}$/;

function normalizeTaskDigest(value) {
  if (typeof value !== "string" || !BLAKE3_512.test(value)) return null;
  return value.startsWith("blake3-512:") ? value.slice("blake3-512:".length) : value;
}

function validTaskDigest(value) {
  return normalizeTaskDigest(value) !== null;
}

function deny(res, status, code) {
  return res.status(status).json({
    error: "Parallel execution denied",
    code,
    execution_performed: false,
  });
}

function verifierStatus(error) {
  const code = error && error.code;
  if ([
    "GATEONE_VERIFIER_NOT_CONFIGURED",
    "GATEONE_VERIFIER_UNAVAILABLE",
    "GATEONE_VERIFIER_TIMEOUT",
    "GATEONE_VERIFIER_BAD_RESPONSE",
    "GATEONE_TRUST_STORE_UNAVAILABLE",
  ].includes(code)) return 503;
  return 403;
}

/**
 * A task-bound GateOne receipt is required before inference.
 * The server selects the required capability and constructs the task payload;
 * callers cannot choose a weaker capability or substitute an unrelated payload.
 */
function createParallelGateMiddleware({
  verifyReceipt,
  requiredCapability,
  buildTaskPayload,
  audience = "devassist420",
  clock = () => Date.now(),
} = {}) {
  if (typeof verifyReceipt !== "function") {
    throw new TypeError("a cryptographic GateOne receipt verifier is required");
  }
  if (typeof requiredCapability !== "string" || !requiredCapability.trim()) {
    throw new TypeError("a server-selected capability is required");
  }
  if (typeof buildTaskPayload !== "function") {
    throw new TypeError("a server-side task payload builder is required");
  }
  if (typeof clock !== "function") throw new TypeError("clock must be a function");

  return async function parallelGateAuthorization(req, res, next) {
    const body = req.body;
    const envelope = body && body.genesis_envelope;
    const taskId = envelope && envelope.envelope_id;
    const taskDigest = normalizeTaskDigest(envelope && envelope.digest);
    const receipt = body && body.gate_authorization;

    if (!envelope || typeof envelope !== "object" || Array.isArray(envelope) ||
        typeof taskId !== "string" || !taskId.trim() || !taskDigest) {
      return deny(res, 400, "GENESIS_TASK_ENVELOPE_REQUIRED");
    }
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      return deny(res, 403, "GATE_AUTHORIZATION_REQUIRED");
    }

    let taskPayload;
    try {
      taskPayload = buildTaskPayload(req);
    } catch {
      return deny(res, 400, "TASK_PAYLOAD_INVALID");
    }
    if (!taskPayload || typeof taskPayload !== "object" || Array.isArray(taskPayload)) {
      return deny(res, 400, "TASK_PAYLOAD_INVALID");
    }

    let claims;
    try {
      claims = await verifyReceipt(receipt, {
        task_id: taskId,
        task_digest: taskDigest,
        capability: requiredCapability,
        task_envelope: envelope,
        task_payload: taskPayload,
        audience,
      });
    } catch (error) {
      return deny(res, verifierStatus(error), error && error.code || "GATEONE_VERIFIER_UNAVAILABLE");
    }

    if (!claims || claims.signature_verified !== true ||
        claims.issuer !== "gateone" ||
        claims.decision !== "ALLOW" ||
        claims.task_id !== taskId ||
        claims.task_digest !== taskDigest ||
        claims.capability !== requiredCapability ||
        typeof claims.authorization_id !== "string" || !claims.authorization_id ||
        typeof claims.identity_id !== "string" || !claims.identity_id ||
        !(claims.provenance_sequence === null ||
          (Number.isInteger(claims.provenance_sequence) && claims.provenance_sequence >= 0)) ||
        !Array.isArray(claims.scopes) || claims.scopes.length === 0 ||
        !claims.scopes.every((scope) => typeof scope === "string" && scope.length > 0) ||
        !Array.isArray(claims.scopes) ||
        typeof claims.expires_at_utc !== "string") {
      return deny(res, 403, "GATEONE_RECEIPT_BINDING_INVALID");
    }

    const expiry = Date.parse(claims.expires_at_utc);
    if (!Number.isFinite(expiry) || expiry <= clock()) {
      return deny(res, 403, "GATEONE_RECEIPT_EXPIRED");
    }

    // Preserve the three distinct planes; do not merge identity, authorization,
    // or provenance into one signer field.
    req.parallelTaskId = taskId;
    req.parallelTaskDigest = taskDigest;
    req.parallelCapability = requiredCapability;
    req.parallelIdentityId = claims.identity_id;
    req.parallelAuthorizationId = claims.authorization_id;
    req.parallelProvenanceSequence = claims.provenance_sequence;
    req.parallelScopes = Object.freeze([...claims.scopes]);
    req.parallelAuthorization = claims;
    req.parallelTaskPayload = taskPayload;
    return next();
  };
}

/** Express-compatible entry point using process-local verifier configuration. */
function requireParallelGateAuthorization(req, res, next) {
  const locals = req.app && req.app.locals;
  if (!locals || typeof locals.verifyGateOneReceipt !== "function" ||
      typeof locals.parallelRequiredCapability !== "string" ||
      typeof locals.buildParallelTaskPayload !== "function") {
    return deny(res, 503, "GATEONE_VERIFIER_NOT_CONFIGURED");
  }
  return createParallelGateMiddleware({
    verifyReceipt: (receipt, expected) => locals.verifyGateOneReceipt(receipt, expected),
    requiredCapability: locals.parallelRequiredCapability,
    buildTaskPayload: (request) => locals.buildParallelTaskPayload(request),
    audience: locals.parallelAudience || "devassist420",
  })(req, res, next);
}

module.exports = {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
  normalizeTaskDigest,
};
