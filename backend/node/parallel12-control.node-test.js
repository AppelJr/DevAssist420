"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, test } = require("node:test");
const { blake3 } = require("@noble/hashes/blake3.js");

const {
  AuditRuntime,
  appendUlpaChain,
  verifyUlpaChain,
  readUlpaEntries,
  ULPA_GENESIS,
} = require("./audit-runtime");
const {
  PIPELINE_REGISTRY,
  PIPELINE_SLOT_COUNT,
  MAX_ACTIVE_LANES,
  ParallelLaneSemaphore,
} = require("./parallel12-control");
const { LocalCircuit, createShortcutRoute } = require("./local-control-plane");
const { createParallelGateMiddleware } = require("./parallel-gate-middleware");

const tempRoots = [];
function temporaryDirectory() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "sovereignty-parallel12-"));
  tempRoots.push(root);
  return root;
}

after(() => {
  for (const root of tempRoots) fs.rmSync(root, { recursive: true, force: true });
});

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return value;
}

function canonicalBytes(value) {
  return Buffer.from(JSON.stringify(canonical(value)), "utf8");
}

function eventPayload(overrides = {}) {
  return {
    schema_version: "ulpa.event/1.1",
    event_id: crypto.randomUUID(),
    observed_at: new Date().toISOString(),
    invocation_ref: crypto.randomUUID(),
    question_ref: crypto.randomUUID(),
    provider: "local-inference-adapter",
    model: "local-test-model",
    event_type: "PROVIDER_INVOCATION",
    invocation_status: "PASS",
    evidence_status: "UNVERIFIABLE",
    input_tokens: null,
    output_tokens: null,
    cost_microunits: null,
    currency: "USD",
    measurement_source: "Parallel-12 runtime test",
    evidence_ref: null,
    session_ref: crypto.randomUUID(),
    turn_ref: crypto.randomUUID(),
    turn_sequence: 1,
    billing_status: "UNVERIFIABLE",
    ...overrides,
  };
}

function writeLegacyUlpaEntry(filePath, payload, profile, previousHash = null) {
  const isSha256 = profile === "sha256";
  const body = {
    ...payload,
    ...(profile === "blake3" ? { hash_algorithm: "blake3" } : {}),
    prev_hash: previousHash || (isSha256 ? "0".repeat(64) : ULPA_GENESIS),
  };
  const bytes = canonicalBytes(body);
  const entryHash = isSha256
    ? crypto.createHash("sha256").update(bytes).digest("hex")
    : Buffer.from(blake3(bytes, { dkLen: 32 })).toString("hex");
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.appendFileSync(filePath, canonicalBytes({ ...body, entry_hash: entryHash }).toString("utf8") + "\n");
  return { ...body, entry_hash: entryHash };
}

const TEST_PIPELINE_REGISTRY = PIPELINE_REGISTRY.map((slot) => slot.pipeline_id === "pipeline-001"
  ? { ...slot, configuration: "CONFIGURED", adapter_id: "test-adapter", provider_lane_id: "pipe-04" }
  : slot);

function authorization(overrides = {}) {
  return {
    pipeline_id: "pipeline-001",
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

function runtimeAt(root, pipelineRegistry = PIPELINE_REGISTRY) {
  return new AuditRuntime({
    scarPath: path.join(root, "audit", "scar.jsonl"),
    ulpaPath: path.join(root, "audit", "ulpa.jsonl"),
    pipelineRegistry,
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
    pipelineRegistry: TEST_PIPELINE_REGISTRY,
  });
  const leases = [];
  for (let index = 0; index < 12; index += 1) {
    leases.push(semaphore.acquire({
      sessionRef: "session-0001",
      taskId: "task-0001",
      invocationRef: `invocation-${index + 1}`,
      authorizationId: "auth-0001",
      pipelineId: "pipeline-001",
    }));
  }
  assert.equal(semaphore.activeCount(), 12);
  assert.throws(() => semaphore.acquire({
    sessionRef: "session-0001",
    taskId: "task-0001",
    invocationRef: "invocation-13",
    authorizationId: "auth-0001",
    pipelineId: "pipeline-001",
  }), (error) => error.code === "PARALLEL_CAPACITY_EXHAUSTED" && error.statusCode === 429);

  leases[0].release();
  const replacement = semaphore.acquire({
    sessionRef: "session-0001",
    taskId: "task-0001",
    invocationRef: "invocation-replacement",
    authorizationId: "auth-0001",
    pipelineId: "pipeline-001",
  });
  assert.equal(semaphore.activeCount(), 12);
  for (const lease of leases.slice(1)) lease.release();
  replacement.release();
  assert.equal(semaphore.activeCount(), 0);
});

test("ULPA reads legacy SHA-256 and appends the canonical BLAKE3-256 V1 profile", () => {
  const file = path.join(temporaryDirectory(), "legacy-sha256-ulpa.jsonl");
  writeLegacyUlpaEntry(file, eventPayload(), "sha256");
  const appended = appendUlpaChain(file, eventPayload());
  const verification = verifyUlpaChain(file);
  assert.equal(verification.valid, true);
  assert.equal(verification.entries, 2);
  assert.equal(appended.hash_algorithm, "blake3");
  assert.equal(appended.hash_profile, "ULPA-BLAKE3-256-V1");
  assert.equal(appended.entry_hash.length, 64);
  const entries = readUlpaEntries(file);
  assert.equal(entries[0].hash_algorithm, undefined);
  assert.equal(entries[0].hash_profile, undefined);
  assert.equal(entries[1].hash_profile, "ULPA-BLAKE3-256-V1");
});

test("ULPA reads legacy unversioned BLAKE3 and upgrades without changing historical bytes", () => {
  const file = path.join(temporaryDirectory(), "legacy-blake3-ulpa.jsonl");
  const legacy = writeLegacyUlpaEntry(file, eventPayload(), "blake3");
  const before = fs.readFileSync(file);
  const appended = appendUlpaChain(file, eventPayload());
  const afterBytes = fs.readFileSync(file);
  assert.equal(afterBytes.subarray(0, before.length).equals(before), true);
  assert.equal(appended.hash_profile, "ULPA-BLAKE3-256-V1");
  assert.equal(verifyUlpaChain(file).valid, true);
  assert.equal(readUlpaEntries(file)[0].entry_hash, legacy.entry_hash);
});

test("ULPA rejects a downgrade from the versioned BLAKE3-256 profile", () => {
  const file = path.join(temporaryDirectory(), "ulpa-no-downgrade.jsonl");
  const current = appendUlpaChain(file, eventPayload());
  writeLegacyUlpaEntry(file, eventPayload(), "sha256", current.entry_hash);
  const verification = verifyUlpaChain(file);
  assert.equal(verification.valid, false);
  assert.match(verification.errors[0], /downgrade/);
});

test("new ULPA invocations use the canonical genesis/profile and preserve unknown billing", () => {
  const runtime = runtimeAt(temporaryDirectory());
  const result = runtime.recordInvocation({
    context: {
      session_ref: crypto.randomUUID(),
      turn_ref: crypto.randomUUID(),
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
  assert.equal(result.ulpa.hash_algorithm, "blake3");
  assert.equal(result.ulpa.hash_profile, "ULPA-BLAKE3-256-V1");
  assert.equal(result.ulpa.prev_hash, ULPA_GENESIS);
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

test("closed pipeline registry blocks execution until a configured slot is owner-approved", () => {
  const closedRuntime = runtimeAt(temporaryDirectory());
  const closedContext = closedRuntime.beginTurn({ headers: {}, path: "/api/v1/chat", method: "POST" });
  closedRuntime.recordAuthorization(closedContext, authorization(), { decision: "ALLOW" });
  assert.throws(() => closedRuntime.acquireParallelLane(closedContext, {
    invocationRef: crypto.randomUUID(),
    provider: "local-inference-adapter",
    model: "local-test-model",
  }), (error) => error.code === "PIPELINE_NOT_CONFIGURED" && error.statusCode === 403);
  assert.equal(closedRuntime.parallelStatus().configured_pipeline_slots, 0);

  const missingPipelineRuntime = runtimeAt(temporaryDirectory(), TEST_PIPELINE_REGISTRY);
  const missingPipelineContext = missingPipelineRuntime.beginTurn({ headers: {}, path: "/api/v1/chat", method: "POST" });
  missingPipelineRuntime.recordAuthorization(missingPipelineContext, authorization({ pipeline_id: null }), { decision: "ALLOW" });
  assert.throws(() => missingPipelineRuntime.acquireParallelLane(missingPipelineContext, {
    invocationRef: crypto.randomUUID(),
    provider: "local-inference-adapter",
    model: "local-test-model",
  }), (error) => error.code === "PIPELINE_ID_REQUIRED" && error.statusCode === 403);

  const runtime = runtimeAt(temporaryDirectory(), TEST_PIPELINE_REGISTRY);
  const context = runtime.beginTurn({ headers: {}, path: "/api/v1/chat", method: "POST" });
  runtime.recordAuthorization(context, authorization(), { decision: "ALLOW" });
  const lease = runtime.acquireParallelLane(context, {
    invocationRef: crypto.randomUUID(),
    provider: "local-inference-adapter",
    model: "local-test-model",
  });
  assert.equal(lease.slot >= 1 && lease.slot <= 12, true);
  lease.release();

  const events = runtime.scarEntries();
  assert.equal(events.some((event) => event.event_type === "PARALLEL_LANE_ACQUIRED" && event.pipeline_id === "pipeline-001"), true);
  assert.equal(events.some((event) => event.event_type === "PARALLEL_LANE_RELEASED" && event.pipeline_id === "pipeline-001"), true);
  const status = runtime.parallelStatus();
  assert.equal(status.registered_pipeline_slots, 60);
  assert.equal(status.configured_pipeline_slots, 1);
  assert.equal(status.max_active_lanes, 12);
  assert.equal(status.active_lanes, 0);
});


test("shortcut pipeline denial is 403, performs no network access, and does not trip the circuit", async () => {
  const circuit = new LocalCircuit({ failureThreshold: 1, cooldownMs: 10_000 });
  const route = createShortcutRoute({
    executeInference: async () => {
      const error = new Error("pipeline is not configured");
      error.code = "PIPELINE_NOT_CONFIGURED";
      error.statusCode = 403;
      error.executionPerformed = false;
      throw error;
    },
    stateStore: {
      selectedModel: { id: "local-test-model" },
      state: { maxTokens: 256 },
      recordUsage() { throw new Error("usage must not be recorded for a denied task"); },
    },
    logger: { warn() {} },
    circuit,
  });
  const req = {
    body: { text: "do not execute", pipeline_id: "pipeline-001" },
    parallelAuthorization: {
      signature_verified: true,
      decision: "ALLOW",
      authorization_id: "auth-shortcut",
      task_id: "task-shortcut",
      task_digest: "d".repeat(128),
      identity_id: "owner-0001",
      capability: "cap-inference-0001",
      scopes: ["ai.inference"],
      hash_algorithm: "BLAKE3-512",
      signature_algorithm: "ML-DSA-87",
      expires_at_utc: new Date(Date.now() + 60_000).toISOString(),
    },
    parallelCapability: "ai.inference",
    auditContext: {
      session_ref: crypto.randomUUID(),
      turn_ref: crypto.randomUUID(),
      turn_sequence: 1,
    },
  };
  const res = {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await route(req, res);
  assert.equal(res.statusCode, 403);
  assert.equal(res.body.code, "PIPELINE_NOT_CONFIGURED");
  assert.equal(res.body.execution_performed, false);
  assert.equal(res.body.network_accessed, false);
  assert.equal(circuit.state, "closed");
});


test("rejected GateOne task envelopes are appended to SCAR before the denial response", async () => {
  const runtime = runtimeAt(temporaryDirectory());
  const context = runtime.beginTurn({ headers: {}, path: "/api/v1/chat", method: "POST" });
  const middleware = createParallelGateMiddleware({
    verifyReceipt: async () => { throw new Error("must not verify a malformed task envelope"); },
    recordDenial: (req, denial) => runtime.recordDenial(context, {
      ...denial,
      request_path: req.path,
    }),
  });
  const req = { body: {}, path: "/api/v1/chat", method: "POST" };
  const res = {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await middleware(req, res, () => { throw new Error("next must not run for a malformed envelope"); });
  assert.equal(res.statusCode, 400);
  assert.equal(res.body.code, "TASK_ENVELOPE_BINDING_REQUIRED");
  const denial = runtime.scarEntries().find((event) => event.event_type === "GATEONE_AUTHORIZATION_DENIED");
  assert.ok(denial);
  assert.equal(denial.result, "DENIED");
  assert.equal(denial.who, "UNVERIFIED_REQUEST_PRINCIPAL");
  assert.equal(denial.execution_performed, false);
  assert.equal(denial.network_accessed, false);
});
