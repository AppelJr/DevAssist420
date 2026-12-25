const test = require("node:test")
const assert = require("node:assert/strict")
const schema = require("./authorization-ui-schema.json")

test("authorization schema describes the current unsigned evidence contract", () => {
  assert.ok(schema.required.includes("evidence_event_id"))
  assert.ok(schema.required.includes("evidence_status"))
  assert.equal(schema.properties.evidence_status.const, "UNSIGNED_LOCAL_JSONL")
  assert.equal(schema.properties.verdict.properties.algorithm.const, "none")
  assert.equal(schema.properties.verdict.properties.signature_status.const, "not_implemented")
  assert.equal(schema.properties.verdict.properties.action.const, "unattested")
  assert.equal(schema.properties.network_accessed.const, false)
})
