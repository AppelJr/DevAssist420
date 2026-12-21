"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { PassThrough } = require("node:stream");
const {
  createGateOneReceiptVerifier,
  normalizeTaskDigest,
} = require("./gateone-receipt-verifier");

const digest = "a".repeat(128);
const envelope = { envelope_id: "task-1", digest };
const payload = { messages: [], model_id: "company/model-a", max_tokens: 64, context: {} };
const receipt = { schema_version: "sovereignty.gate.authorization.v2" };
const claims = {
  signature_verified: true,
  issuer: "gateone",
  decision: "ALLOW",
  task_id: "task-1",
  task_digest: digest,
  capability: "ai.inference",
  authorization_id: "gate-auth-1",
  identity_id: "owner:device",
  provenance_sequence: 4,
  scopes: ["ai.inference"],
  expires_at_utc: "2099-01-01T00:00:00Z",
};

function fakeSpawn(result, capture) {
  return (command, args, options) => {
    capture.command = command;
    capture.args = args;
    capture.options = options;
    const child = new EventEmitter();
    child.stdin = new PassThrough();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.kill = () => true;
    let input = "";
    child.stdin.on("data", (chunk) => { input += chunk.toString("utf8"); });
    child.stdin.on("finish", () => {
      capture.input = JSON.parse(input);
      process.nextTick(() => {
        child.stdout.write(JSON.stringify(result));
        child.emit("close", result.ok ? 0 : 1);
      });
    });
    return child;
  };
}

function configuredVerifier(spawnProcess) {
  return createGateOneReceiptVerifier({
    gateOneRoot: "/opt/sovereignty/gateone",
    python: "/opt/venv/bin/python",
    publicKeyB64: "public-key-only",
    trustDbPath: "/var/lib/sovereignty/gateone.sqlite",
    oqsInstallPath: "/opt/liboqs",
    spawnProcess,
    timeoutMs: 1000,
  });
}

test("normalizes BLAKE3-512 task digest prefix", () => {
  assert.equal(normalizeTaskDigest("blake3-512:" + digest), digest);
  assert.equal(normalizeTaskDigest(digest), digest);
  assert.equal(normalizeTaskDigest("a".repeat(64)), null);
  assert.equal(normalizeTaskDigest("sha256:" + "a".repeat(64)), null);
});

test("fails closed when verifier configuration is incomplete", async () => {
  const verify = createGateOneReceiptVerifier({ gateOneRoot: "/opt/gateone" });
  await assert.rejects(
    verify(receipt, {
      task_id: "task-1",
      task_digest: digest,
      capability: "ai.inference",
      task_envelope: envelope,
      task_payload: payload,
    }),
    (error) => error.code === "GATEONE_VERIFIER_NOT_CONFIGURED",
  );
});

test("invokes fixed local verifier without shell and preserves separate claims", async () => {
  const capture = {};
  const verify = configuredVerifier(fakeSpawn({ ok: true, claims }, capture));
  const result = await verify(receipt, {
    task_id: "task-1",
    task_digest: "blake3-512:" + digest,
    capability: "ai.inference",
    task_envelope: envelope,
    task_payload: payload,
  });

  assert.equal(result.identity_id, "owner:device");
  assert.equal(result.authorization_id, "gate-auth-1");
  assert.equal(result.provenance_sequence, 4);
  assert.equal(capture.command, "/opt/venv/bin/python");
  assert.deepEqual(capture.args, ["/opt/sovereignty/gateone/scripts/verify_authorization_receipt.py"]);
  assert.equal(capture.options.shell, false);
  assert.equal(capture.options.cwd, "/opt/sovereignty/gateone");
  assert.equal(capture.input.expected_task_digest, digest);
  assert.equal(capture.input.expected_audience, "devassist420");
  assert.equal(capture.input.expected_capability_id, "ai.inference");
  assert.deepEqual(capture.input.task_payload, payload);
  assert.equal(capture.options.env.GATEONE_MLDSA87_PUBLIC_KEY_B64, "public-key-only");
  assert.equal(capture.options.env.PYTHONPATH, "/opt/sovereignty/gateone/src");
});

test("maps verifier rejection to a typed fail-closed error", async () => {
  const verify = configuredVerifier(fakeSpawn({
    ok: false,
    reason_code: "GATEONE_RECEIPT_REPLAY_OR_EXPIRED",
  }, {}));
  await assert.rejects(
    verify(receipt, {
      task_id: "task-1",
      task_digest: digest,
      capability: "ai.inference",
      task_envelope: envelope,
      task_payload: payload,
    }),
    (error) => error.code === "GATEONE_RECEIPT_REPLAY_OR_EXPIRED",
  );
});
