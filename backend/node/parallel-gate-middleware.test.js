"use strict";

const {
  createParallelGateMiddleware,
  requireParallelGateAuthorization,
  validTaskDigest,
  normalizeTaskDigest,
} = require("./parallel-gate-middleware");

function response() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; },
  };
}

const digest = "a".repeat(128);
const taskPayload = {
  messages: [{ role: "user", content: "test" }],
  model_id: "company/model-a",
  max_tokens: 128,
  context: {},
};
const envelope = {
  envelope_id: "genesis-task-1",
  digest,
  constraints: { scope: ["ai.inference"], payload_digest: "b".repeat(128) },
};
const receipt = { schema_version: "sovereignty.gate.authorization.v2" };

function claims(overrides = {}) {
  return {
    signature_verified: true,
    issuer: "gateone",
    decision: "ALLOW",
    task_id: envelope.envelope_id,
    task_digest: digest,
    capability: "ai.inference",
    authorization_id: "gate-auth-unique-1",
    identity_id: "owner:device",
    provenance_sequence: 12,
    scopes: ["ai.inference"],
    expires_at_utc: "2099-01-01T00:00:00Z",
    ...overrides,
  };
}

function middleware(verifyReceipt, overrides = {}) {
  return createParallelGateMiddleware({
    verifyReceipt,
    requiredCapability: "ai.inference",
    buildTaskPayload: () => taskPayload,
    ...overrides,
  });
}

test("accepts only BLAKE3-512 task digests", () => {
  expect(validTaskDigest(digest)).toBe(true);
  expect(validTaskDigest("blake3-512:" + digest)).toBe(true);
  expect(normalizeTaskDigest("blake3-512:" + digest)).toBe(digest);
  expect(validTaskDigest("a".repeat(64))).toBe(false);
  expect(validTaskDigest("sha256:" + "a".repeat(64))).toBe(false);
  expect(validTaskDigest("c".repeat(127))).toBe(false);
});

test("missing Genesis envelope is denied before verifier invocation", async () => {
  const verifyReceipt = jest.fn();
  const gate = middleware(verifyReceipt);
  const req = { body: { gate_authorization: receipt } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(400);
  expect(res.body.code).toBe("GENESIS_TASK_ENVELOPE_REQUIRED");
  expect(verifyReceipt).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

test("missing authorization is denied before execution", async () => {
  const verifyReceipt = jest.fn();
  const gate = middleware(verifyReceipt);
  const req = { body: { genesis_envelope: envelope } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATE_AUTHORIZATION_REQUIRED");
  expect(res.body.execution_performed).toBe(false);
  expect(verifyReceipt).not.toHaveBeenCalled();
  expect(next).not.toHaveBeenCalled();
});

test("verifies receipt against server-selected capability and exact task payload", async () => {
  const verifyReceipt = jest.fn(async (_receipt, expected) => claims({
    task_id: expected.task_id,
    task_digest: expected.task_digest,
    capability: expected.capability,
  }));
  const gate = middleware(verifyReceipt);
  const req = { body: { genesis_envelope: envelope, gate_authorization: receipt } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(verifyReceipt).toHaveBeenCalledWith(receipt, {
    task_id: envelope.envelope_id,
    task_digest: digest,
    capability: "ai.inference",
    task_envelope: envelope,
    task_payload: taskPayload,
    audience: "devassist420",
  });
  expect(next).toHaveBeenCalledTimes(1);
  expect(req.parallelIdentityId).toBe("owner:device");
  expect(req.parallelAuthorizationId).toBe("gate-auth-unique-1");
  expect(req.parallelProvenanceSequence).toBe(12);
  expect(req.parallelTaskDigest).toBe(digest);
});

test("caller cannot select a weaker capability", async () => {
  const verifyReceipt = jest.fn(async () => claims({ capability: "workspace.read" }));
  const gate = middleware(verifyReceipt);
  const req = {
    body: {
      genesis_envelope: envelope,
      gate_authorization: receipt,
      capability: "workspace.read",
    },
  };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATEONE_RECEIPT_BINDING_INVALID");
  expect(next).not.toHaveBeenCalled();
});

test("task-mismatched authorization is denied", async () => {
  const gate = middleware(async () => claims({ task_digest: "c".repeat(128) }));
  const req = { body: { genesis_envelope: envelope, gate_authorization: receipt } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATEONE_RECEIPT_BINDING_INVALID");
  expect(next).not.toHaveBeenCalled();
});

test("expired authorization is denied", async () => {
  const gate = middleware(
    async () => claims({ expires_at_utc: "2000-01-01T00:00:00Z" }),
    { clock: () => Date.parse("2026-12-21T00:00:00Z") },
  );
  const req = { body: { genesis_envelope: envelope, gate_authorization: receipt } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATEONE_RECEIPT_EXPIRED");
  expect(next).not.toHaveBeenCalled();
});

test("verifier configuration failure is unavailable, never allow", async () => {
  const gate = middleware(async () => {
    throw Object.assign(new Error("not configured"), { code: "GATEONE_VERIFIER_NOT_CONFIGURED" });
  });
  const req = { body: { genesis_envelope: envelope, gate_authorization: receipt } };
  const res = response();
  const next = jest.fn();

  await gate(req, res, next);

  expect(res.statusCode).toBe(503);
  expect(res.body.code).toBe("GATEONE_VERIFIER_NOT_CONFIGURED");
  expect(next).not.toHaveBeenCalled();
});

test("require middleware refuses missing process-local verifier", () => {
  const req = { body: { genesis_envelope: envelope, gate_authorization: receipt }, app: { locals: {} } };
  const res = response();
  const next = jest.fn();

  requireParallelGateAuthorization(req, res, next);

  expect(res.statusCode).toBe(503);
  expect(res.body.code).toBe("GATEONE_VERIFIER_NOT_CONFIGURED");
  expect(next).not.toHaveBeenCalled();
});
