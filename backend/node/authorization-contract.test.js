"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const controlPlane = require("./local-control-plane");
const { authorizationEvidence } = controlPlane;

test("DevAssist records GateOne verification instead of minting local authority", () => {
  const claims = {
    authorization_id: "gate-auth-test",
    task_id: "task-test",
    task_digest: "a".repeat(128),
    identity_id: "owner-test",
    capability: "cap-speak",
    scopes: ["shortcut:speak_response"],
    signature_verified: true,
  };
  const evidence = authorizationEvidence(claims, "req-test", "speak_response");

  assert.equal(evidence.decision, "GATEONE_RECEIPT_VERIFIED");
  assert.equal(evidence.authorization_id, "gate-auth-test");
  assert.equal(evidence.task_id, "task-test");
  assert.equal(evidence.identity_id, "owner-test");
  assert.equal(evidence.signature_verified, true);
  assert.equal(evidence.evidence_status, "VERIFIED_BY_GATEONE");
});

test("the former actor-label authorization function is no longer exported", () => {
  assert.equal(controlPlane.authorizationDecision, undefined);
});
