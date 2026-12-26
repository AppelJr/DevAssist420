"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
} = require("./parallel-gate-middleware");

function spy(implementation = () => undefined) {
  const calls = [];
  const wrapped = (...args) => {
    calls.push(args);
    return implementation(...args);
  };
  wrapped.mock = { calls };
  return wrapped;
}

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
  assert.equal(validTaskDigest("a".repeat(128)), true);
  assert.equal(validTaskDigest("a".repeat(64)), false);
  assert.equal(validTaskDigest("blake3-512:" + "b".repeat(128)), false);
  assert.equal(validTaskDigest("sha256:" + "a".repeat(64)), false);
  assert.equal(validTaskDigest("a".repeat(127)), false);
});

test("missing GateOne receipt is denied before verification or execution", async () => {
  const verifyReceipt = spy();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, gateone_receipt: undefined } };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATE_AUTHORIZATION_REQUIRED");
  assert.equal(res.body.execution_performed, false);
  assert.equal(verifyReceipt.mock.calls.length, 0);
  assert.equal(next.mock.calls.length, 0);
});

test("verifies receipt against the exact Genesis envelope, payload, target, and capability", async () => {
  const verifyReceipt = spy(async () => claims());
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: task };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.deepEqual(verifyReceipt.mock.calls[0], [task.gateone_receipt, {
    task_envelope: task.task_envelope,
    task_payload: task.task_payload,
    expected_task_id: task.task_id,
    expected_task_digest: task.task_digest,
    expected_capability_id: task.capability_id,
    expected_audience: "devassist420",
  }]);
  assert.equal(next.mock.calls.length, 1);
  assert.equal(req.parallelTaskId, task.task_id);
  assert.equal(req.parallelTaskDigest, task.task_digest);
  assert.equal(req.parallelCapabilityId, task.capability_id);
  assert.equal(req.parallelCapability, task.capability);
  assert.equal(req.parallelTarget, task.target);
  assert.equal(req.parallelScope, task.scope);
  assert.equal(req.parallelAuthorizationId, "gate-auth-1");
  assert.equal(req.parallelScope, task.scope);
  assert.deepEqual(req.sovereigntyIdentity, { id: "owner-1" });
});

test("task-mismatched authorization is denied", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => claims({ task_digest: "c".repeat(128) }),
  });
  const req = { body: task };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
  assert.equal(next.mock.calls.length, 0);
});

test("target substitution is denied before verifier invocation", async () => {
  const verifyReceipt = spy();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, target: "repo://different-target" } };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 400);
  assert.equal(res.body.code, "TASK_ENVELOPE_BINDING_REQUIRED");
  assert.equal(verifyReceipt.mock.calls.length, 0);
  assert.equal(next.mock.calls.length, 0);
});

test("expired authorization is denied", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => claims({ expires_at_utc: "2000-01-01T00:00:00Z" }),
    clock: () => Date.parse("2026-12-13T00:00:00Z"),
  });
  const req = { body: task };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
  assert.equal(next.mock.calls.length, 0);
});

test("missing host verifier is a visible configuration error", () => {
  const req = { body: task, app: { locals: {} } };
  const res = response();
  const next = spy();

  requireParallelGateAuthorization(req, res, next);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, "GATEONE_VERIFIER_NOT_CONFIGURED");
  assert.equal(next.mock.calls.length, 0);
});

test("verifier transport failure is reported as unavailable, not allow", async () => {
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => { throw new Error("GateOne unavailable"); },
  });
  const req = { body: task };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, "GATEONE_VERIFIER_UNAVAILABLE");
  assert.equal(next.mock.calls.length, 0);
});

test("malformed Genesis task digest is rejected before verifier invocation", async () => {
  const verifyReceipt = spy();
  const middleware = createParallelGateMiddleware({ verifyReceipt });
  const req = { body: { ...task, task_digest: "bad" } };
  const res = response();
  const next = spy();

  await middleware(req, res, next);

  assert.equal(res.statusCode, 400);
  assert.equal(res.body.code, "TASK_ENVELOPE_BINDING_REQUIRED");
  assert.equal(verifyReceipt.mock.calls.length, 0);
  assert.equal(next.mock.calls.length, 0);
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
    const next = spy();
    await middleware(req, res, next);
    assert.equal(res.statusCode, 403);
    assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
    assert.equal(next.mock.calls.length, 0);
  }
});


test("receipt scope is distinct from capability identifier", async () => {
  const verifyReceipt = spy(async () => claims({ scopes: ["ai.inference"] }));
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
  const next = spy();
  await middleware(req, res, next);
  assert.equal(next.mock.calls.length, 1);
  assert.equal(req.parallelCapabilityId, "cap-inference");
  assert.equal(req.parallelCapability, "capability-opaque-7");
  assert.equal(req.parallelScope, "ai.inference");
});
