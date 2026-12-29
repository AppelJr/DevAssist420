"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
} = require("./parallel-gate-middleware");
const { createGateOneReceiptVerifier } = require("./gateone-receipt-verifier");
const { RealGateOneTestAuthority } = require("./test-support/real-gateone-authority");

function response() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; },
  };
}

const authority = new RealGateOneTestAuthority();
const middleware = () => createParallelGateMiddleware({
  verifyReceipt: authority.verifyReceipt.bind(authority),
});

test("accepts only raw 128-hex Genesis BLAKE3-512 task digests", () => {
  assert.equal(validTaskDigest("a".repeat(128)), true);
  assert.equal(validTaskDigest("a".repeat(64)), false);
  assert.equal(validTaskDigest("blake3-512:" + "b".repeat(128)), false);
  assert.equal(validTaskDigest("sha256:" + "a".repeat(64)), false);
  assert.equal(validTaskDigest("a".repeat(127)), false);
});

test("a real ML-DSA-87 GateOne receipt authorizes its exact task envelope", async () => {
  const issued = authority.issueTask({
    input: { operation_input: "read-only repository inspection" },
  });
  const req = { body: issued.body };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 200);
  assert.equal(nextCalled, true);
  assert.equal(req.parallelTaskId, issued.body.task_id);
  assert.equal(req.parallelTaskDigest, issued.taskDigest);
  assert.equal(req.parallelCapabilityId, "cap-inference");
  assert.equal(req.parallelCapability, "ai.inference");
  assert.equal(req.parallelTarget, "service://devassist420/local-inference");
  assert.equal(req.parallelScope, "ai.inference");
  assert.equal(req.parallelAuthorization.signature_verified, true);
  assert.equal(req.parallelAuthorization.hash_algorithm, "BLAKE3-512");
  assert.equal(req.parallelAuthorization.signature_algorithm, "ML-DSA-87");
  assert.deepEqual(req.sovereigntyIdentity, { id: "owner:test-device" });
});

test("missing GateOne receipt is denied before execution", async () => {
  const issued = authority.issueTask();
  const req = { body: { ...issued.body, gateone_receipt: undefined } };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATE_AUTHORIZATION_REQUIRED");
  assert.equal(res.body.execution_performed, false);
  assert.equal(nextCalled, false);
});

test("a cryptographically valid receipt for another task is denied", async () => {
  const expectedTask = authority.issueTask({ taskId: "expected-task" });
  const otherTask = authority.issueTask({ taskId: "other-task" });
  const req = {
    body: {
      ...expectedTask.body,
      gateone_receipt: otherTask.gateoneReceipt,
    },
  };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
  assert.equal(nextCalled, false);
});

test("target substitution is denied before receipt verification", async () => {
  const issued = authority.issueTask();
  const req = {
    body: {
      ...issued.body,
      target: "repo://different-target",
    },
  };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 400);
  assert.equal(res.body.code, "TASK_ENVELOPE_BINDING_REQUIRED");
  assert.equal(nextCalled, false);
});

test("expired but correctly signed authorization is denied", async () => {
  const now = new Date();
  const issued = authority.issueTask({
    now,
    issuedAt: new Date(now.getTime() - 10_000).toISOString(),
    expiresAt: new Date(now.getTime() - 1_000).toISOString(),
  });
  const req = { body: issued.body };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
  assert.equal(nextCalled, false);
});

test("a verifier with missing GateOne configuration fails closed", async () => {
  const unavailableVerifier = createGateOneReceiptVerifier({});
  const unavailable = createParallelGateMiddleware({ verifyReceipt: unavailableVerifier });
  const issued = authority.issueTask();
  const req = { body: issued.body };
  const res = response();
  let nextCalled = false;

  await unavailable(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, "GATEONE_VERIFIER_NOT_CONFIGURED");
  assert.equal(nextCalled, false);
});

test("malformed Genesis task digest is rejected before verification", async () => {
  const issued = authority.issueTask();
  const req = { body: { ...issued.body, task_digest: "bad" } };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 400);
  assert.equal(res.body.code, "TASK_ENVELOPE_BINDING_REQUIRED");
  assert.equal(nextCalled, false);
});

test("receipt identity must match the signed task actor", async () => {
  const issued = authority.issueTask();
  const req = {
    body: {
      ...issued.body,
      task_envelope: { ...issued.taskEnvelope, actor: "owner:other-device" },
    },
  };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "GATEONE_RECEIPT_BINDING_INVALID");
  assert.equal(nextCalled, false);
});

test("receipt scope is verified independently from capability identifier", async () => {
  const issued = authority.issueTask({
    capabilityId: "cap-inference",
    capability: "capability-opaque-7",
    scope: "ai.inference",
  });
  const req = { body: issued.body };
  const res = response();
  let nextCalled = false;

  await middleware()(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 200);
  assert.equal(nextCalled, true);
  assert.equal(req.parallelCapabilityId, "cap-inference");
  assert.equal(req.parallelCapability, "capability-opaque-7");
  assert.equal(req.parallelScope, "ai.inference");
});

test("missing host verifier is a visible configuration error and records denial", () => {
  const denials = [];
  const req = {
    body: {},
    app: { locals: { recordGateOneDenial: (_request, denial) => denials.push(denial) } },
  };
  const res = response();
  let nextCalled = false;

  requireParallelGateAuthorization(req, res, () => { nextCalled = true; });

  assert.equal(res.statusCode, 503);
  assert.equal(res.body.code, "GATEONE_VERIFIER_NOT_CONFIGURED");
  assert.equal(nextCalled, false);
  assert.deepEqual(denials, [{ status: 503, code: "GATEONE_VERIFIER_NOT_CONFIGURED" }]);
});
