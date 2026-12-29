"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, test } = require("node:test");

const {
  AuditRuntime,
  appendChain,
  verifyChain,
  readEntries,
} = require("./audit-runtime");
const {
  PIPELINE_REGISTRY,
  PIPELINE_SLOT_COUNT,
  MAX_ACTIVE_LANES,
  ParallelLaneSemaphore,
} = require("./parallel12-control");

const tempRoots = [];
function temporaryDirectory() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sovereignty-parallel12-"));
  tempRoots.push(root);
  return root;
}

after(() => {
  for (const root of tempRoots) fs.rmSync(root, { recursive: true, force: true });
});

function authorization(overrides = {}) {
  return {
    signature_verified: true,
    decision: "ALLOW",
    authorization_id: "auth-0001",
    task_id: "task-0001",
    task_digest: "a".repeat(128),
    identity_id: "owner-0001",
    capability_id: "cap-inference-0001",
    scopes: ["ai.inference"],
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    ...overrides,
  };
}

function runtimeAt(root) {
  return new AuditRuntime({
    scarPath: path.join(root, "audit", "scar.jsonl"),
    ulpaPath: path.join(root, "audit", "ulpa.jsonl"),
  });
}

test("60 logical pipeline slots are registered closed and unconfigured", () => {
  assert.equal(PIPELINE_SLOT_COUNT, 60);
  assert.equal(PIPELINE_REGISTRY.length, 60);
  assert.equal(PIPELINE_REGISTRY[0].pipeline_id, "pipeline-001");
  assert.equal(PIPELINE_REGISTRY[59].pipeline_id, "pipeline-060");
  assert.ok(PIPELINE_REGISTRY.every((slot) =>
    slot.state === "CLOSED" &&
    slot.configuration === "UNCONFIGURED" &&
    slot.adapter_id === null &&
    slot.provider_lane_id === null
  ));
  assert.equal(MAX_ACTIVE_LANES, 12);
});

test("the durable semaphore admits at most twelve concurrent leases", () => {
  const semaphore = new ParallelLaneSemaphore({
    storageDir: path.join(temporaryDirectory(), "lanes"),
  });
  const leases = [];
  for (let index = 0; index < 12; index += 1) {
    leases.push(semaphore.acquire({
      sessionRef: "session-0001",
      taskId: "task-0001",
      invocationRef: `invocation-${index + 1}`,
      authorizationId: "auth-0001",
    }));
  }
  assert.equal(semaphore.activeCount(), 12);
  assert.throws(() => semaphore.acquire({
    sessionRef: "session-0001",
    taskId: "task-0001",
    invocationRef: "invocation-13",
    authorizationId: "auth-0001",
  }), (error) => error.code === "PARALLEL_CAPACITY_EXHAUSTED" && error.statusCode === 429);

  leases[0].release();
  const replacement = semaphore.acquire({
    sessionRef: "session-0001",
    taskId: "task-0001",
    invocationRef: "invocation-replacement",
    authorizationId: "auth-0001",
  });
  assert.equal(semaphore.activeCount(), 12);
  for (const lease of leases.slice(1)) lease.release();
  replacement.release();
  assert.equal(semaphore.activeCount(), 0);
});

test("ULPA verifies legacy SHA-256 and unversioned BLAKE3-256, then appends BLAKE3-256", () => {
  const file = path.join(temporaryDirectory(), "legacy-ulpa.jsonl");
  appendChain(file, {
    schema_version: "ulpa.event/1.1",
    event_type: "PROVIDER_INVOCATION",
    invocation_ref: "legacy-sha256",
  }, "sha256");

  appendChain(file, {
    schema_version: "ulpa.event/1.1",
    event_type: "PROVIDER_INVOCATION",
    invocation_ref: "new-blake3-256",
    integrity: { algorithm: "BLAKE3-256", profile: "ULPA-BLAKE3-256-V1" },
  }, "blake3-256", null, ["sha256", "blake3-256"]);

  const verification = verifyChain(file, "blake3-256", ["sha256", "blake3-256"]);
  assert.equal(verification.valid, true);
  assert.equal(verification.entries, 2);
  const entries = readEntries(file, "blake3-256", ["sha256", "blake3-256"]);
  assert.equal(entries[0].invocation_ref, "legacy-sha256");
  assert.equal(entries[1].invocation_ref, "new-blake3-256");
  assert.equal(entries[1].integrity.algorithm, "BLAKE3-256");
  assert.equal(entries[1].entry_hash.length, 64);
});

test("unversioned legacy BLAKE3-256 records remain read/verify compatible", () => {
  const file = path.join(temporaryDirectory(), "legacy-blake3-ulpa.jsonl");
  appendChain(file, {
    schema_version: "ulpa.event/1.1",
    event_type: "PROVIDER_INVOCATION",
    invocation_ref: "legacy-blake3",
  }, "blake3-256");
  const verification = verifyChain(file, "blake3-256", ["sha256", "blake3-256"]);
  assert.equal(verification.valid, true);
  assert.equal(verification.entries, 1);
});

test("new ULPA invocations use BLAKE3-256 and never claim unknown billing as zero", () => {
  const runtime = runtimeAt(temporaryDirectory());
  const result = runtime.recordInvocation({
    context: {
      session_ref: "session-0002",
      turn_ref: "turn-0002",
      turn_sequence: 1,
      identity_id: "owner-0001",
      authorization_verified: true,
      authorization_decision: "ALLOW",
      authorization_event_hash: "b".repeat(128),
      authorization_id: "auth-0002",
      task_id: "task-0002",
    },
    invocationRef: crypto.randomUUID(),
    provider: "local-inference-adapter",
    model: "local-test-model",
    status: "PASS",
  });
  assert.equal(result.ulpa.integrity.algorithm, "BLAKE3-256");
  assert.equal(result.ulpa.entry_hash.length, 64);
  assert.equal(result.ulpa.billing_status, "UNVERIFIABLE");
  assert.equal(result.ulpa.cost_microunits, null);
  const report = runtime.report();
  assert.equal(report.ulpa.valid, true);
  assert.equal(report.total_cost_status, "INCOMPLETE");
});

test("verified GateOne receipt creates one sign-in event; explicit sign-out closes the session", () => {
  const runtime = runtimeAt(temporaryDirectory());
  const context = runtime.beginTurn({
    headers: {},
    path: "/api/v1/chat",
    method: "POST",
  });
  runtime.recordAuthorization(context, authorization(), { decision: "ALLOW" });
  runtime.recordAuthorization(context, authorization({
    authorization_id: "auth-0002",
    task_id: "task-0002",
    task_digest: "c".repeat(128),
  }), { decision: "ALLOW" });

  let entries = runtime.scarEntries();
  assert.equal(entries.filter((event) => event.event_type === "SESSION_SIGNED_IN").length, 1);
  assert.equal(context.authorization_verified, true);

  assert.throws(() => runtime.recordAuthorization(context, authorization({
    identity_id: "different-owner",
  }), { decision: "ALLOW" }), (error) => error.code === "SESSION_IDENTITY_MISMATCH");

  const result = runtime.signOut(context);
  assert.equal(result.signed_out, true);
  entries = runtime.scarEntries();
  assert.equal(entries.filter((event) => event.event_type === "SESSION_SIGNED_OUT").length, 1);
  assert.throws(() => runtime.recordAuthorization(context, authorization(), { decision: "ALLOW" }),
    (error) => error.code === "SESSION_CLOSED");
  assert.equal(runtime.report().session_lifecycle.active_session_count, 0);
});

test("Parallel-12 lease requires verified task authority and records acquire/release in SCAR", () => {
  const runtime = runtimeAt(temporaryDirectory());
  const context = runtime.beginTurn({ headers: {}, path: "/api/v1/chat", method: "POST" });
  assert.throws(() => runtime.acquireParallelLane(context, {
    invocationRef: "invocation-0001",
    provider: "local-inference-adapter",
    model: "local-test-model",
  }), (error) => error.code === "PARALLEL_AUTHORIZATION_REQUIRED");

  runtime.recordAuthorization(context, authorization(), { decision: "ALLOW" });
  const lease = runtime.acquireParallelLane(context, {
    invocationRef: "invocation-0001",
    provider: "local-inference-adapter",
    model: "local-test-model",
  });
  assert.equal(lease.slot >= 1 && lease.slot <= 12, true);
  lease.release();

  const events = runtime.scarEntries();
  assert.equal(events.some((event) => event.event_type === "PARALLEL_LANE_ACQUIRED"), true);
  assert.equal(events.some((event) => event.event_type === "PARALLEL_LANE_RELEASED"), true);
  const status = runtime.parallelStatus();
  assert.equal(status.registered_pipeline_slots, 60);
  assert.equal(status.max_active_lanes, 12);
  assert.equal(status.active_lanes, 0);
});
