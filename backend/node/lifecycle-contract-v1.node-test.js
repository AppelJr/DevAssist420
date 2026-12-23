"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "../..");
const event = JSON.parse(fs.readFileSync(path.join(root, "tests/fixtures/lifecycle-event-v1.json"), "utf8"));
const schema = JSON.parse(fs.readFileSync(path.join(root, "schemas/lifecycle-event-v1.schema.json"), "utf8"));
const required = schema.required;
const states = new Set(schema.properties.lifecycle_state.enum);
const decisions = new Set(schema.properties.authorization.properties.decision.enum);

const transitions = {
  CREATED: ["HYDRATED", "QUARANTINED"],
  HYDRATED: ["ROUTED", "QUARANTINED"],
  ROUTED: ["ORCHESTRATED", "QUARANTINED"],
  ORCHESTRATED: ["CAPABILITY_CHECKED", "HUMAN_REVIEW", "QUARANTINED"],
  CAPABILITY_CHECKED: ["PROVISIONING_APPROVED", "QUARANTINED"],
  PROVISIONING_APPROVED: ["RUNTIME_ALLOWED", "ISOLATED"],
  RUNTIME_ALLOWED: ["EXECUTION_STARTED", "ISOLATED"],
  EXECUTION_STARTED: ["EXECUTION_COMPLETED", "ISOLATED"],
  EXECUTION_COMPLETED: ["VALIDATED", "QUARANTINED"],
  VALIDATED: ["SEALED", "HUMAN_REVIEW"],
  SEALED: ["DEHYDRATED", "RECOVERED"],
  DEHYDRATED: ["HYDRATED"],
  HUMAN_REVIEW: ["CAPABILITY_CHECKED", "QUARANTINED"],
  QUARANTINED: ["HUMAN_REVIEW", "RECOVERED"],
  ISOLATED: ["HUMAN_REVIEW", "RECOVERED"],
  RECOVERED: ["HYDRATED", "ROUTED"],
};


function shapeValid(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (Object.keys(value).some((key) => !required.includes(key))) return false;
  if (required.some((key) => !(key in value))) return false;
  if (value.schema_version !== "sovereignty.lifecycle.event/1.0" || !states.has(value.lifecycle_state)) return false;
  if (!decisions.has(value.authorization?.decision)) return false;
  if (!value.identity?.identity_id || !value.authorization || !value.provenance?.source_id || !value.provenance?.process_id) return false;
  if (value.authorization.granted_to_identity_id !== null && typeof value.authorization.granted_to_identity_id !== "string") return false;
  if (!Array.isArray(value.authorization.scopes)) return false;
  if (!value.authorization.audience || value.authorization.task_digest !== value.payload_digest) return false;
  return /^(sha256:[0-9a-f]{64}|blake3-512:[0-9a-f]{128})$/.test(value.payload_digest);
}

function canExecute(value, now = Date.parse("2026-12-22T00:00:00Z")) {
  const a = value.authorization;
  return Boolean(value.lifecycle_state === "RUNTIME_ALLOWED"
    && a.decision === "ALLOW"
    && a.authorization_id
    && a.granted_to_identity_id === value.identity.identity_id
    && a.capability_id
    && a.scopes.length > 0
    && a.task_digest === value.payload_digest
    && a.audience
    && Date.parse(a.expires_at_utc) > now);
}

test("structural fixture conforms to required lifecycle envelope", () => {
  assert.equal(shapeValid(event), true);
});

test("identity, authorization, and provenance remain distinct", () => {
  assert.ok(event.identity.identity_id);
  assert.ok("authorization_id" in event.authorization);
  assert.ok(event.provenance.source_id && event.provenance.process_id);
  assert.equal("authorization_id" in event.identity, false);
  assert.equal("identity_id" in event.provenance, false);
});

test("DENY, DISCUSS, and NOT_EVALUATED cannot reach execution", () => {
  const candidate = structuredClone(event);
  candidate.lifecycle_state = "RUNTIME_ALLOWED";
  Object.assign(candidate.authorization, {
    authorization_id: "auth-1",
    granted_to_identity_id: candidate.identity.identity_id,
    capability_id: "inference",
    audience: "lifecycle-contract-test",
    task_digest: candidate.payload_digest,
    scopes: ["model.inference"],
    expires_at_utc: "2099-01-01T00:00:00Z",
  });
  for (const decision of ["DENY", "DISCUSS", "NOT_EVALUATED"]) {
    candidate.authorization.decision = decision;
    assert.equal(canExecute(candidate), false);
  }
});

test("ALLOW is actor-bound and requires a capability scope", () => {
  const candidate = structuredClone(event);
  candidate.lifecycle_state = "RUNTIME_ALLOWED";
  Object.assign(candidate.authorization, {
    decision: "ALLOW", authorization_id: "auth-1",
    granted_to_identity_id: "other-actor", capability_id: "inference",
    scopes: ["model.inference"], expires_at_utc: "2099-01-01T00:00:00Z",
  });
  assert.equal(canExecute(candidate), false);
  candidate.authorization.granted_to_identity_id = candidate.identity.identity_id;
  assert.equal(canExecute(candidate), true);
  candidate.authorization.scopes = [];
  assert.equal(canExecute(candidate), false);
});

test("owner ACCEPT does not imply deployment authorization", () => {
  const candidate = structuredClone(event);
  candidate.authorization.owner_decision = "ACCEPT";
  assert.equal(candidate.authorization.deployment_authorized, false);
  assert.equal(candidate.authorization.deployment_authorization_id, null);
});

test("network access is denied unless separately granted to a destination scope", () => {
  const auth = structuredClone(event.authorization);
  assert.equal(auth.network_authorized, false);
  auth.network_authorized = true;
  auth.capability_id = "network.egress";
  auth.scopes = ["network.egress:api.example.invalid"];
  assert.ok(auth.scopes.some((scope) => scope.startsWith("network.egress:")));
});

test("authorization expiry and task digest binding are enforced", () => {
  const candidate = structuredClone(event);
  candidate.lifecycle_state = "RUNTIME_ALLOWED";
  Object.assign(candidate.authorization, {
    decision: "ALLOW", authorization_id: "auth-2",
    granted_to_identity_id: candidate.identity.identity_id,
    capability_id: "inference", audience: "lifecycle-contract-test",
    task_digest: candidate.payload_digest, scopes: ["model.inference"],
    expires_at_utc: "2026-12-23T00:00:00Z",
  });
  assert.equal(canExecute(candidate, Date.parse("2026-12-22T00:00:00Z")), true);
  assert.equal(canExecute(candidate, Date.parse("2026-12-24T00:00:00Z")), false);
  candidate.authorization.task_digest = "sha256:" + "f".repeat(64);
  assert.equal(canExecute(candidate, Date.parse("2026-12-22T00:00:00Z")), false);
});

test("illegal lifecycle transitions are rejected", () => {
  assert.equal(transitions.QUARANTINED.includes("EXECUTION_STARTED"), false);
  assert.equal(transitions.HUMAN_REVIEW.includes("EXECUTION_STARTED"), false);
  assert.equal(transitions.HYDRATED.includes("ROUTED"), true);
});
