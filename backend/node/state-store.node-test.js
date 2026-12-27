"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { PQCProvider } = require("./pqc-provider");
const { LocalStateStore, canonicalJson } = require("./state-store");

function issueGateOneTestReceipt(pqcProvider, task, identityId) {
  const pair = pqcProvider.generateKeyPair();
  const now = new Date();
  const unsigned = {
    schema_version: "sovereignty.gate.authorization.v2",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    issuer: "gateone",
    audiences: ["devassist420"],
    task_id: task.task_id,
    task_digest: task.task_digest,
    authorization_id: "gate-auth-test-0001",
    allowed: true,
    identity_id: identityId,
    capability_id: task.capability_id,
    scopes: [task.scope],
    policy_hash: pqcProvider.hash(Buffer.from("owner-approved-test-policy", "utf8")),
    provenance_sequence: 12,
    issued_at: now.toISOString(),
    expires_at: new Date(now.getTime() + 60_000).toISOString()
  };
  const digest = pqcProvider.hash(Buffer.from(canonicalJson(unsigned), "utf8"));
  const signature = pqcProvider.sign(Buffer.from(digest, "hex"), pair.secretKey);
  const receipt = {
    ...unsigned,
    digest,
    signature_b64: signature.toString("base64")
  };
  const claims = pqcProvider.verifyGateOneReceipt(
    receipt,
    {
      task_id: task.task_id,
      task_digest: task.task_digest,
      capability: task.capability_id,
      scope: task.scope
    },
    pair.publicKey.toString("base64")
  );
  assert.ok(claims, "GateOne receipt must pass real ML-DSA-87 verification");
  assert.equal(claims.signature_verified, true);
  return claims;
}

test("LocalStateStore uses BLAKE3-512 and ML-DSA-87; deletion requires a verified GateOne receipt", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-pqc-state-"));
  try {
    const pqcProvider = new PQCProvider();
    const store = new LocalStateStore(path.join(root, "state.json"), {
      pqcProvider,
      keyDir: path.join(root, "keys")
    });
    const entry = store.addMemory({ content: "owner-approved memory", author: "owner:device" });
    assert.equal(entry.hash_algorithm, "BLAKE3-512");
    assert.equal(entry.signature_algorithm, "ML-DSA-87");
    assert.equal(store.verifyMemoryEntry(entry), true);
    assert.equal(entry.delete_task.capability, "memory.delete");
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: true }),
      (error) => error.code === "GATEONE_AUTHORIZATION_REQUIRED"
    );
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: false, authorization: {} }),
      (error) => error.code === "MEMORY_DELETE_CONFIRMATION_REQUIRED"
    );
    const authorization = issueGateOneTestReceipt(pqcProvider, entry.delete_task, "owner:device");
    assert.equal(store.deleteMemory(entry.id, { confirmDelete: true, authorization }), true);
    assert.equal(store.listMemory().length, 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("LocalStateStore rejects tampered memory entries", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-pqc-tamper-"));
  try {
    const store = new LocalStateStore(path.join(root, "state.json"), {
      pqcProvider: new PQCProvider(), keyDir: path.join(root, "keys")
    });
    const entry = store.addMemory({ content: "immutable evidence", author: "owner:device" });
    const stored = store.state.memory[0];
    stored.content = "tampered";
    assert.equal(store.verifyMemoryEntry(stored), false);
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: true, authorization: {} }),
      (error) => error.code === "STATE_STORE_INTEGRITY_FAILURE"
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("LocalStateStore does not silently reset corrupt state", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-pqc-corrupt-"));
  try {
    const statePath = path.join(root, "state.json");
    fs.writeFileSync(statePath, "{broken", { mode: 0o600 });
    assert.throws(
      () => new LocalStateStore(statePath, { pqcProvider: new PQCProvider(), keyDir: path.join(root, "keys") }),
      (error) => error.code === "STATE_STORE_CORRUPT"
    );
    assert.equal(fs.readFileSync(statePath, "utf8"), "{broken");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("runtime mode cannot claim hybrid or online without a bound provider adapter", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-runtime-mode-"));
  try {
    const store = new LocalStateStore(path.join(root, "state.json"), {
      pqcProvider: new PQCProvider(),
      keyDir: path.join(root, "keys")
    });
    assert.equal(store.setRuntimeMode("offline"), "offline");
    for (const mode of ["hybrid", "online"]) {
      assert.throws(
        () => store.setRuntimeMode(mode),
        (error) => error.code === "RUNTIME_MODE_NOT_BOUND" && error.statusCode === 409
      );
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
