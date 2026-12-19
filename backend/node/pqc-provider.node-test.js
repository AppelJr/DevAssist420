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
