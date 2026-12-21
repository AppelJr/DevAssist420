"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const app = require("./index");

const digest = "a".repeat(128);
const envelope = {
  schema_version: "sovereignty.genesis.task-envelope.v3",
  hash_algorithm: "BLAKE3-512",
  signature_algorithm: "ML-DSA-87",
  envelope_id: "task-devassist-1",
  digest,
  constraints: { scope: ["ai.inference"], payload_digest: "b".repeat(128) },
};
const receipt = { schema_version: "sovereignty.gate.authorization.v2" };

async function withServer(run) {
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  try {
    const address = server.address();
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
}

test("chat route denies before inference when Genesis envelope is absent", async () => {
  await withServer(async (base) => {
    const response = await fetch(`${base}/api/v1/chat`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ message: "must not execute" }),
    });
    const body = await response.json();
    assert.equal(response.status, 400);
    assert.equal(body.code, "GENESIS_TASK_ENVELOPE_REQUIRED");
    assert.equal(body.execution_performed, false);
  });
});

test("chat route invokes GateOne verifier before provider execution", async () => {
  const calls = [];
  app.locals.verifyGateOneReceipt = async (suppliedReceipt, expected) => {
    calls.push({ suppliedReceipt, expected });
    return {
      signature_verified: true,
      issuer: "gateone",
      decision: "ALLOW",
      task_id: expected.task_id,
      task_digest: expected.task_digest,
      capability: expected.capability,
      authorization_id: "gate-auth-devassist-1",
      identity_id: "owner:device",
      provenance_sequence: 9,
      scopes: ["ai.inference"],
      expires_at_utc: "2099-01-01T00:00:00Z",
    };
  };

  await withServer(async (base) => {
    const response = await fetch(`${base}/api/v1/chat`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        message: "authorized test",
        modelId: "company/model-a",
        maxTokens: 64,
        context: { source: "test" },
        genesis_envelope: envelope,
        gate_authorization: receipt,
      }),
    });
    const body = await response.json();

    // The default inference provider is deliberately unconfigured in CI.
    // Reaching this 503 proves the GateOne middleware admitted the request;
    // no external provider call or production inference is claimed.
    assert.equal(response.status, 503);
    assert.equal(body.code, "INFERENCE_PROVIDER_NOT_CONFIGURED");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].suppliedReceipt, receipt);
    assert.equal(calls[0].expected.task_id, "task-devassist-1");
    assert.equal(calls[0].expected.task_digest, digest);
    assert.equal(calls[0].expected.capability, "ai.inference");
    assert.deepEqual(calls[0].expected.task_payload, {
      messages: [{ role: "user", content: "authorized test" }],
      model_id: "company/model-a",
      max_tokens: 64,
      context: { source: "test" },
    });
  });
});
