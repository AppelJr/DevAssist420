const test = require("node:test");
const assert = require("node:assert/strict");
const schema = require("./authorization-ui-schema.json");

test("authorization schema requires signed GateOne-backed BLAKE3/ML-DSA evidence", () => {
  assert.ok(schema.required.includes("identity_id"));
  assert.ok(schema.required.includes("requested_scope"));
  assert.ok(schema.required.includes("authorization_id"));
  assert.ok(schema.required.includes("provenance_sequence"));
  assert.equal(schema.properties.evidence_status.const, "SIGNED_SCAR_JSONL");
  assert.equal(schema.properties.hash_algorithm.const, "BLAKE3-512");
  assert.equal(schema.properties.signature_algorithm.const, "ML-DSA-87");
  assert.equal(schema.properties.verdict.properties.algorithm.const, "ML-DSA-87");
  assert.equal(schema.properties.verdict.properties.signature_status.const, "VERIFIED");
  assert.equal(schema.properties.network_accessed.const, false);
});
