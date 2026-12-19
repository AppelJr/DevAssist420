"use strict";

function validTaskDigest(value) {
  if (typeof value !== "string" || value.length !== 128) return false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (!((code >= 48 && code <= 57) || (code >= 97 && code <= 102))) return false;
  }
  return true;
}

function deny(res, status, code) {
  return res.status(status).json({
    error: "Parallel execution denied",
    code,
    execution_performed: false,
  });
}

/**
 * The verifier must cryptographically verify the GateOne receipt and return
 * claims from that verified receipt. This middleware never mints authority.
 */
function createParallelGateMiddleware({ verifyReceipt, clock = () => Date.now() } = {}) {
  if (typeof verifyReceipt !== "function") {
    throw new TypeError("a cryptographic GateOne receipt verifier is required");
  }
  if (typeof clock !== "function") throw new TypeError("clock must be a function");

  return async function parallelGateAuthorization(req, res, next) {
    const body = req.body;
    const taskId = body && body.task_id;
    const taskDigest = body && body.task_digest;
    const capability = body && body.capability;
    const scope = body && body.scope;
    const receipt = req.sovereigntyAuthorization;

    if (typeof taskId !== "string" || !taskId.trim() ||
        !validTaskDigest(taskDigest) ||
        typeof capability !== "string" || !capability.trim() ||
        typeof scope !== "string" || !scope.trim()) {
      return deny(res, 400, "TASK_ENVELOPE_BINDING_REQUIRED");
    }
    if (!receipt) return deny(res, 403, "GATE_AUTHORIZATION_REQUIRED");

    let claims;
    try {
      claims = await verifyReceipt(receipt, {
        task_id: taskId,
        task_digest: taskDigest,
        capability,
        scope,
      });
    } catch {
      return deny(res, 503, "GATEONE_VERIFIER_UNAVAILABLE");
    }

    if (!claims || claims.signature_verified !== true ||
        claims.issuer !== "gateone" ||
        claims.decision !== "ALLOW" ||
        claims.task_id !== taskId ||
        claims.task_digest !== taskDigest ||
        claims.capability !== capability ||
        typeof claims.authorization_id !== "string" ||
        !claims.authorization_id ||
        typeof claims.identity_id !== "string" ||
        !claims.identity_id ||
        !Array.isArray(claims.scopes) ||
        !claims.scopes.includes(scope) ||
        !(claims.provenance_sequence === null ||
          (Number.isInteger(claims.provenance_sequence) && claims.provenance_sequence >= 0)) ||
        typeof claims.expires_at_utc !== "string") {
      return deny(res, 403, "GATEONE_RECEIPT_BINDING_INVALID");
    }

    const expiry = Date.parse(claims.expires_at_utc);
    if (!Number.isFinite(expiry) || expiry <= clock()) {
      return deny(res, 403, "GATEONE_RECEIPT_EXPIRED");
    }

    req.parallelTaskId = taskId;
    req.parallelTaskDigest = taskDigest;
    req.parallelCapability = capability;
    req.parallelScope = scope;
    req.parallelAuthorizationId = claims.authorization_id;
    req.parallelAuthorization = claims;
    req.sovereigntyIdentity = { id: claims.identity_id };
    return next();
  };
}

/**
 * Express-compatible entry point. The host must install a real verifier at
 * app.locals.verifyGateOneReceipt; absence is a visible configuration error.
 */
function requireParallelGateAuthorization(req, res, next) {
  const verifier = req.app && req.app.locals && req.app.locals.verifyGateOneReceipt;
  if (typeof verifier !== "function") {
    return deny(res, 503, "GATEONE_VERIFIER_NOT_CONFIGURED");
  }
  return createParallelGateMiddleware({ verifyReceipt: verifier })(req, res, next);
}

module.exports = {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
};
