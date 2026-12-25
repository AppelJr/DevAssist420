const controlPlane = require("./local-control-plane")
const { authorizationEvidence } = controlPlane

test("DevAssist records GateOne verification instead of minting local authority", () => {
  const claims = {
    authorization_id: "gate-auth-test",
    task_id: "task-test",
    task_digest: "a".repeat(128),
    identity_id: "owner-test",
    capability: "cap-speak",
    scopes: ["shortcut:speak_response"],
    signature_verified: true,
  }
  const evidence = authorizationEvidence(claims, "req-test", "speak_response")

  expect(evidence.decision).toBe("GATEONE_RECEIPT_VERIFIED")
  expect(evidence.authorization_id).toBe("gate-auth-test")
  expect(evidence.task_id).toBe("task-test")
  expect(evidence.identity_id).toBe("owner-test")
  expect(evidence.signature_verified).toBe(true)
  expect(evidence.evidence_status).toBe("VERIFIED_BY_GATEONE")
})

test("the former actor-label authorization function is no longer exported", () => {
  expect(controlPlane.authorizationDecision).toBeUndefined()
})
