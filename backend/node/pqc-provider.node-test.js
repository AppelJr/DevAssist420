"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { PQCProvider } = require("./pqc-provider");

test("liboqs provider reports real PQC algorithms enabled", () => {
  const provider = new PQCProvider();
  const health = provider.health();
  assert.equal(health.provider, "liboqs-python");
  assert.equal(health.mldsa87_enabled, true);
  assert.equal(health.mlkem768_enabled, true);
  assert.equal(health.slh_dsa_enabled, true);
  assert.equal(health.hash_algorithm, "BLAKE3-512");
});

test("liboqs ML-DSA-87 signs and verifies; tampering is rejected", () => {
  const provider = new PQCProvider();
  const pair = provider.generateKeyPair();
  const message = Buffer.from("DevAssist420 ML-DSA-87 provider test");
  const signature = provider.sign(message, pair.secretKey);
  assert.equal(provider.verify(message, signature, pair.publicKey), true);
  assert.equal(provider.verify(Buffer.from("tampered"), signature, pair.publicKey), false);
});

test("BLAKE3-512 supports empty input and returns 128 hex characters", () => {
  const digest = new PQCProvider().hash(Buffer.alloc(0));
  assert.equal(digest.length, 128);
  assert.ok(digest.startsWith("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"));
});


test("GateOne v2 receipt verifier binds task digest, capability, identity, and ML-DSA-87", () => {
  const provider = new PQCProvider();
  const pair = provider.generateKeyPair();
  const issued = new Date();
  const expires = new Date(issued.getTime() + 60000);
  const taskDigest = provider.hash(Buffer.from("canonical task envelope"));
  const unsigned = {
    schema_version: "sovereignty.gate.authorization.v2",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    issuer: "gateone",
    audiences: ["devassist420"],
    task_id: "memory-delete:entry-1",
    task_digest: taskDigest,
    authorization_id: "gate-auth-1",
    allowed: true,
    identity_id: "owner:device",
    capability_id: "memory.delete",
    scopes: ["memory.delete"],
    policy_hash: "policy-v2",
    provenance_sequence: 19,
    issued_at: issued.toISOString(),
    expires_at: expires.toISOString(),
  };
  const { canonicalJson } = require("./state-store");
  const digest = provider.hash(Buffer.from(canonicalJson(unsigned), "utf8"));
  const signature = provider.sign(Buffer.from(digest, "hex"), pair.secretKey);
  const receipt = { ...unsigned, digest, signature_b64: signature.toString("base64") };
  const expected = { task_id: unsigned.task_id, task_digest: taskDigest, capability: "memory.delete", scope: "memory.delete" };
  const claims = provider.verifyGateOneReceipt(receipt, expected, pair.publicKey.toString("base64"));
  assert.equal(claims.signature_verified, true);
  assert.equal(claims.identity_id, "owner:device");
  assert.equal(claims.authorization_id, "gate-auth-1");
  assert.equal(claims.provenance_sequence, 19);
  assert.equal(claims.capability, "memory.delete");
  assert.equal(provider.verifyGateOneReceipt(receipt, { ...expected, capability: "memory.write" }, pair.publicKey.toString("base64")), null);
});
