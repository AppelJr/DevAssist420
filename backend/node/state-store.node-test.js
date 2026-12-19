"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { PQCProvider } = require("./pqc-provider");
const { LocalStateStore } = require("./state-store");

test("LocalStateStore uses BLAKE3-512 and ML-DSA-87; deletion requires GateOne authorization", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-pqc-state-"));
  try {
    const pqcProvider = new PQCProvider();
    const store = new LocalStateStore(path.join(root, "state.json"), {
      pqcProvider,
      keyDir: path.join(root, "keys"),
    });
    const entry = store.addMemory({ content: "owner-approved memory", author: "owner:device" });
    assert.equal(entry.hash_algorithm, "BLAKE3-512");
    assert.equal(entry.signature_algorithm, "ML-DSA-87");
    assert.equal(store.verifyMemoryEntry(entry), true);
    assert.equal(entry.delete_task.capability, "memory.delete");
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: true }),
      (error) => error.code === "GATEONE_AUTHORIZATION_REQUIRED",
    );
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: false, authorization: {} }),
      (error) => error.code === "MEMORY_DELETE_CONFIRMATION_REQUIRED",
    );
    const authorization = {
      signature_verified: true, issuer: "gateone", decision: "ALLOW",
      capability: entry.delete_task.capability,
      task_id: entry.delete_task.task_id,
      task_digest: entry.delete_task.task_digest,
      authorization_id: "gate-auth-test", identity_id: "owner:device",
      provenance_sequence: 12, scopes: ["memory.delete"],
      expires_at_utc: "2099-01-01T00:00:00Z",
    };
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
      pqcProvider: new PQCProvider(), keyDir: path.join(root, "keys"),
    });
    const entry = store.addMemory({ content: "immutable evidence", author: "owner:device" });
    const stored = store.state.memory[0];
    stored.content = "tampered";
    assert.equal(store.verifyMemoryEntry(stored), false);
    assert.throws(
      () => store.deleteMemory(entry.id, { confirmDelete: true, authorization: {} }),
      (error) => error.code === "STATE_STORE_INTEGRITY_FAILURE",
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
      (error) => error.code === "STATE_STORE_CORRUPT",
    );
    assert.equal(fs.readFileSync(statePath, "utf8"), "{broken");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
