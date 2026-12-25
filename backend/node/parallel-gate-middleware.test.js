"use strict";

const {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
} = require("./parallel-gate-middleware");

function response() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; },
  };
}

const task = {
  task_id: "task-1",
  task_digest: "a".repeat(128),
  capability_id: "cap-inference",
  capability: "ai.inference",
  target: "repo://Sovereignty-0ne/GitSovereign",
  intent: "ai.inference",
  scope: "repository/read",
  task_envelope: {
    schema_version: "sovereignty.genesis.task-envelope.v3",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    envelope_id: "task-1",
    digest: "a".repeat(128),
    actor: "owner-1",
    intent: "ai.inference",
    target: "repo://Sovereignty-0ne/GitSovereign",
    constraints: { scope: ["repository/read"] },
  },
  task_payload: {
    operation: "ai.inference",
    target: "repo://Sovereignty-0ne/GitSovereign",
    capability_id: "cap-inference",
    capability: "ai.inference",
    scope: "repository/read",
    input: {},
  },
  gateone_receipt: { signed: "opaque" },
};

function claims(overrides = {}) {
  return {
    signature_verified: true,
    issuer: "gateone",
    decision: "ALLOW",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    task_id: task.task_id,
    task_digest: task.task_digest,
    capability: task.capability_id,
    authorization_id: "gate-auth-1",
    identity_id: task.task_envelope.actor,
    provenance_sequence: 4,
    scopes: [task.scope],
    expires_at_utc: "2099-01-01T00:00:00Z",
    ...overrides,
  };
}

test("accepts only raw 128-hex Genesis BLAKE3-512 task digests", () => {
  expect(validTaskDigest("a".repeat(128))).toBe(true);
  expect(validTaskDigest("a".repeat(64))).toBe(false);
  expect(validTaskDigest("blake3-512:" + "b".repeat(128))).toBe(false);
  expect(validTaskDigest("sha256:" + "a".repeat(64))).toBe(false);
  expect(validTaskDigest("a".repeat(127))).toBe(false);
});

test("missing GateOne receipt is denied before verification or execution", async () => {
  const verifyReceipt = jest.fn();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, gateone_receipt: undefined } };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATE_AUTHORIZATION_REQUIRED");
  expect(res.body.execution_performed).toBe(false);
  expect(verifyReceipt).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

test("verifies receipt against the exact Genesis envelope, payload, target, and capability", async () => {
  const verifyReceipt = jest.fn(async () => claims());
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: task };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(verifyReceipt).toHaveBeenCalledWith(task.gateone_receipt, {
    task_envelope: task.task_envelope,
    task_payload: task.task_payload,
    expected_task_id: task.task_id,
    expected_task_digest: task.task_digest,
    expected_capability_id: task.capability_id,
    expected_audience: "devassist420",
  });
  expect(next).toHaveBeenCalledTimes(1);
  expect(req.parallelTaskId).toBe(task.task_id);
  expect(req.parallelTaskDigest).toBe(task.task_digest);
  expect(req.parallelCapabilityId).toBe(task.capability_id);
  expect(req.parallelCapability).toBe(task.capability);
  expect(req.parallelTarget).toBe(task.target);
  expect(req.parallelScope).toBe(task.scope);
  expect(req.parallelAuthorizationId).toBe("gate-auth-1");
  expect(req.parallelScope).toBe(task.scope);
  expect(req.sovereigntyIdentity).toEqual({ id: "owner-1" });
});

test("task-mismatched authorization is denied", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => claims({ task_digest: "c".repeat(128) }),
  });
  const req = { body: task };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATEONE_RECEIPT_BINDING_INVALID");
  expect(next).not.toHaveBeenCalled();
});

test("target substitution is denied before verifier invocation", async () => {
  const verifyReceipt = jest.fn();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, target: "repo://different-target" } };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(400);
  expect(res.body.code).toBe("TASK_ENVELOPE_BINDING_REQUIRED");
  expect(verifyReceipt).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

test("expired authorization is denied", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => claims({ expires_at_utc: "2000-01-01T00:00:00Z" }),
    clock: () => Date.parse("2026-12-13T00:00:00Z"),
  });
  const req = { body: task };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATEONE_RECEIPT_BINDING_INVALID");
  expect(next).not.toHaveBeenCalled();
});

test("missing host verifier is a visible configuration error", () => {
  const req = { body: task, app: { locals: {} } };
  const res = response();
  const next = jest.fn();

  requireParallelGateAuthorization(req, res, next);

  expect(res.statusCode).toBe(503);
  expect(res.body.code).toBe("GATEONE_VERIFIER_NOT_CONFIGURED");
  expect(next).not.toHaveBeenCalled();
});

test("verifier transport failure is reported as unavailable, not allow", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => { throw new Error("GateOne unavailable"); },
  });
  const req = { body: task };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(503);
  expect(res.body.code).toBe("GATEONE_VERIFIER_UNAVAILABLE");
  expect(next).not.toHaveBeenCalled();
});

test("malformed Genesis task digest is rejected before verifier invocation", async () => {
  const verifyReceipt = jest.fn();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, task_digest: "bad" } };
  const res = response();
  const next = jest.fn();

  await middleware(req, res, next);

  expect(res.statusCode).toBe(400);
  expect(res.body.code).toBe("TASK_ENVELOPE_BINDING_REQUIRED");
  expect(verifyReceipt).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});


test("receipt without a distinct identity or matching scope is denied", async () => {
  for (const badClaims of [
    claims({ identity_id: "" }),
    claims({ scopes: ["different.capability"] }),
    claims({ provenance_sequence: -1 }),
  ]) {
    const middleware = createParallelGateMiddleware({ verifyReceipt: async () => badClaims });
    const req = { body: task, sovereigntyAuthorization: { signed: "opaque" } };
    const res = response();
    const next = jest.fn();
    await middleware(req, res, next);
    expect(res.statusCode).toBe(403);
    expect(res.body.code).toBe("GATEONE_RECEIPT_BINDING_INVALID");
    expect(next).not.toHaveBeenCalled();
  }
});


test("receipt scope is distinct from capability identifier", async () => {
  const verifyReceipt = jest.fn(async () => claims({ scopes: ["ai.inference"] }));
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const distinctScopeTask = {
    ...task,
    capability: "capability-opaque-7",
    scope: "ai.inference",
    task_envelope: {
      ...task.task_envelope,
      constraints: { scope: ["ai.inference"] },
    },
    task_payload: {
      ...task.task_payload,
      capability: "capability-opaque-7",
      scope: "ai.inference",
    },
  };
  const req = { body: distinctScopeTask };
  const res = response();
  const next = jest.fn();
  await middleware(req, res, next);
  expect(next).toHaveBeenCalledTimes(1);
  expect(req.parallelCapabilityId).toBe("cap-inference");
  expect(req.parallelCapability).toBe("capability-opaque-7");
  expect(req.parallelScope).toBe("ai.inference");
});
