const { authorizationDecision } = require("./local-control-plane");

function gateClaims(capability = "speak_response", overrides = {}) {
  return {
    signature_verified: true,
    issuer: "gateone",
    decision: "ALLOW",
    task_id: "task-1",
    task_digest: "a".repeat(128),
    capability,
    authorization_id: "gate-auth-1",
    identity_id: "owner:device",
    provenance_sequence: 12,
    scopes: [capability],
    expires_at_utc: "2099-01-01T00:00:00Z",
    ...overrides,
  };
}

function evidenceEmitter(event) {
  return {
    recorded: true,
    event_id: event.event_id,
    entry_hash: "b".repeat(128),
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    signature_status: "VERIFIED",
  };
}

test("missing GateOne receipt is denied and signed as evidence", () => {
  const result = authorizationDecision({
    requestId: "req-denied",
    capability: "speak_response",
    scope: "speak_response",
    gateAuthorization: null,
    evidenceEmitter: (event) => {
      expect(event.authorization.decision).toBe("ACCESS_DENIED");
      return evidenceEmitter(event);
    },
  });
  expect(result.decision).toBe("ACCESS_DENIED");
  expect(result.reason).toBe("gateone_receipt_missing_or_invalid");
  expect(result.ui_state).toBe("AccessDENIED");
  expect(result.evidence_status).toBe("SIGNED_SCAR_JSONL");
  expect(result.evidence_hash).toMatch(/^[0-9a-f]{128}$/);
});

test("valid GateOne receipt is the only source of authorization", () => {
  const result = authorizationDecision({
    requestId: "req-allowed",
    capability: "speak_response",
    scope: "speak_response",
    gateAuthorization: gateClaims(),
    evidenceEmitter,
  });
  expect(result.decision).toBe("GATEONE_AUTHORIZED");
  expect(result.identity_id).toBe("owner:device");
  expect(result.authorization_id).toBe("gate-auth-1");
  expect(result.provenance_sequence).toBe(12);
  expect(result.policy_modified).toBe(false);
  expect(result.override).toBe(false);
  expect(result.verdict.algorithm).toBe("ML-DSA-87");
  expect(result.verdict.signature_status).toBe("VERIFIED");
});

test("a local owner label or override cannot create authority", () => {
  const result = authorizationDecision({
    requestId: "req-spoof",
    capability: "execute_local_command",
    actorType: "owner",
    confirmation: true,
    override: true,
    scopeMatch: true,
    gateAuthorization: null,
    evidenceEmitter,
  });
  expect(result.decision).toBe("ACCESS_DENIED");
  expect(result.override).toBe(false);
});

test("GateOne receipt scope must match the requested capability", () => {
  const result = authorizationDecision({
    requestId: "req-scope",
    capability: "write_repository",
    scope: "write_repository",
    gateAuthorization: gateClaims("speak_response"),
    evidenceEmitter,
  });
  expect(result.decision).toBe("ACCESS_DENIED");
});
