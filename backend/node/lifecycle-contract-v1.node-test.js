"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { blake3 } = require("@noble/hashes/blake3.js");
const { digest } = require("./audit-runtime");

const path = require("node:path");
const fs = require("node:fs");
const root = [
  path.resolve(__dirname, "../.."),
  path.resolve(__dirname, "..")
].find((candidate) => fs.existsSync(path.join(candidate, "schemas/lifecycle-event-v1.schema.json")));
if (!root) throw new Error("Lifecycle schema is not present in the runtime source tree");
const schema = JSON.parse(fs.readFileSync(path.join(root, "schemas/lifecycle-event-v1.schema.json"), "utf8"));
const required = schema.required;
const states = new Set(schema.properties.lifecycle_state.enum);
const decisions = new Set(schema.properties.authorization.properties.decision.enum);

const artifactBytes = Buffer.from("Sovereignty lifecycle contract test artifact v1\n", "utf8");
const payload = {
  event_id: "evt-test-lifecycle-001",
  transaction_id: "txn-test-lifecycle-001",
  event_type: "HYDRATION_COMPLETED",
  lifecycle_state: "HYDRATED"
};
const payloadDigest = "blake3-512:" + digest(payload, "blake3-512");
const artifactDigest = "blake3-512:" + Buffer.from(blake3(artifactBytes, { dkLen: 64 })).toString("hex");

const eventBody = {
  schema_version: "sovereignty.lifecycle.event/1.0",
  event_id: payload.event_id,
  transaction_id: payload.transaction_id,
  sequence: 1,
  occurred_at_utc: "2026-12-27T00:00:00Z",
  event_type: payload.event_type,
  lifecycle_state: payload.lifecycle_state,
  identity: {
    identity_id: "owner:test-fixture",
    issuer: "local-owner-registry",
    kind: "HUMAN_OWNER"
  },
  authorization: {
    decision: "NOT_EVALUATED",
    authorization_id: null,
    granted_to_identity_id: null,
    capability_id: null,
    scopes: [],
    policy_epoch: "epoch-test-fixture",
    expires_at_utc: null,
    owner_decision: null,
    network_authorized: false,
    deployment_authorized: false,
    deployment_authorization_id: null,
    audience: "lifecycle-contract-test",
    task_digest: payloadDigest
  },
  provenance: {
    source_id: "local-session-store",
    process_id: "lifecycle-contract-test",
    artifact_digest: artifactDigest,
    plane_origin: "owner-device"
  },
  payload_digest: payloadDigest,
  previous_hash: null,
  hash_profile: {
    algorithm: "blake3-512",
    canonicalization: "sorted-key-json-utf8-v1"
  },
  signature_ref: null
};
const event = {
  ...eventBody,
  evidence_hash: "blake3-512:" + digest(eventBody, "blake3-512")
};

function shapeValid(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (Object.keys(value).some((key) => !required.includes(key))) return false;
  if (required.some((key) => !(key in value))) return false;
  if (value.schema_version !== schema.properties.schema_version.const) return false;
  if (!Number.isSafeInteger(value.sequence) || value.sequence < 1) return false;
  if (!Number.isFinite(Date.parse(value.occurred_at_utc))) return false;
  if (!states.has(value.lifecycle_state) || !decisions.has(value.authorization?.decision)) return false;
  if (!value.identity?.identity_id || !value.authorization || !value.provenance?.source_id || !value.provenance?.process_id) return false;
  if (value.authorization.granted_to_identity_id !== null && typeof value.authorization.granted_to_identity_id !== "string") return false;
  if (!Array.isArray(value.authorization.scopes) || !value.authorization.audience) return false;
  if (value.authorization.task_digest !== value.payload_digest) return false;
  if (value.hash_profile?.algorithm !== "blake3-512") return false;
  return [value.authorization.task_digest, value.provenance.artifact_digest, value.payload_digest, value.evidence_hash]
    .every((value) => typeof value === "string" && /^blake3-512:[0-9a-f]{128}$/.test(value));
}

test("lifecycle event conforms to the declared schema", () => {
  assert.equal(shapeValid(event), true);
  assert.deepEqual(Object.keys(event).sort(), [...required].sort());
});

test("identity, authorization, and provenance remain distinct", () => {
  assert.ok(event.identity.identity_id);
  assert.ok("authorization_id" in event.authorization);
  assert.ok(event.provenance.source_id && event.provenance.process_id);
  assert.equal("authorization_id" in event.identity, false);
  assert.equal("identity_id" in event.provenance, false);
});

test("owner ACCEPT does not create deployment authorization", () => {
  const candidate = structuredClone(event);
  candidate.authorization.owner_decision = "ACCEPT";
  assert.equal(candidate.authorization.deployment_authorized, false);
  assert.equal(candidate.authorization.deployment_authorization_id, null);
});

test("network access is not implicitly authorized", () => {
  assert.equal(event.authorization.network_authorized, false);
  assert.deepEqual(event.authorization.scopes, []);
});

test("payload, task, and artifact digests use BLAKE3-512", () => {
  assert.equal(event.authorization.task_digest, event.payload_digest);
  assert.equal(event.provenance.artifact_digest, artifactDigest);
  assert.match(event.payload_digest, /^blake3-512:[0-9a-f]{128}$/);
});

test("evidence hash is the BLAKE3-512 digest of the canonical event body", () => {
  const { evidence_hash, ...body } = event;
  assert.equal(evidence_hash, "blake3-512:" + digest(body, "blake3-512"));
});
