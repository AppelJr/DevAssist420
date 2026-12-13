"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  createGovernedInference,
  createModelSelectionWatcher,
  validateFallbackPolicy,
} = require("./model-selection-watcher");

const HASH = "blake3-512:" + "a".repeat(128);
const TASK = { taskId: "task-1", taskDigest: "blake3-512:" + "b".repeat(128) };

function fixture(overrides = {}) {
  const events = [];
  const liveRegistry = new Map([
    ["provider/model-a", {
      model_id: "provider/model-a",
      provider_id: "provider-a",
      status: "available",
      registry_version: "r7",
    }],
  ]);
  const liveCache = new Map([
    ["provider/model-a", {
      model_id: "provider/model-a",
      registry_version: "r7",
      cache_version: "c9",
    }],
  ]);
  const scar = {
    durable: true,
    async record(event) {
      events.push(event);
      return { event_hash: HASH, signature: "scar-machine-signature" };
    },
    async verifyChain() { return true; },
  };
  const watcher = createModelSelectionWatcher({
    liveRegistry,
    liveCache,
    verifyModelHealth: async (model) => ({ verified: true, model_id: model.model_id, status: "healthy" }),
    verifyFallbackApproval: async (policy) => ({
      verified: true,
      approval_id: policy.approval_id,
      approved_by: policy.approved_by,
      approved_at_utc: policy.approved_at_utc,
    }),
    verifyMachineKey: async () => ({ verified: true, key_class: "machine", key_id: "provider-machine-key" }),
    signMachineEvent: async () => ({ signature: "machine-event-signature" }),
    scar,
    ...overrides,
  });
  return { watcher, liveRegistry, liveCache, events, scar };
}

test("exact live model selection records signed durable SCAR before inference", async () => {
  const { watcher, events } = fixture();
  let inferenceCalled = false;
  const infer = createGovernedInference({
    watcher,
    infer: async ({ modelId }) => {
      assert.equal(modelId, "provider/model-a");
      assert.equal(events.length, 1);
      assert.equal(events[0].event_type, "MODEL_SELECTED");
      inferenceCalled = true;
      return "response";
    },
  });
  const result = await infer({ ...TASK, modelId: "provider/model-a", messages: [] });
  assert.equal(inferenceCalled, true);
  assert.equal(result.response, "response");
  assert.equal(result.model_id, "provider/model-a");
  assert.equal(result.route_class, "live");
  assert.equal(events.length, 1);
  assert.equal(events[0].machine_key_id, "provider-machine-key");
  assert.equal(events[0].machine_signature, "machine-event-signature");
});

test("does not fuzzy-match aliases or partial model names", async () => {
  const { watcher } = fixture();
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "model-a" }),
    (error) => error.code === "MODEL_NOT_AVAILABLE",
  );
});

test("cache cannot advertise a model absent from the live registry", async () => {
  const { watcher, liveRegistry } = fixture();
  liveRegistry.delete("provider/model-a");
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "provider/model-a" }),
    (error) => error.code === "MODEL_NOT_AVAILABLE",
  );
});

test("stale live cache blocks model selection", async () => {
  const { watcher, liveCache } = fixture();
  liveCache.set("provider/model-a", {
    model_id: "provider/model-a",
    registry_version: "old",
    cache_version: "c8",
  });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "provider/model-a" }),
    (error) => error.code === "LIVE_MODEL_CACHE_STALE",
  );
});

test("failed model health check prevents SCAR selection and inference", async () => {
  const { events } = fixture({
    verifyModelHealth: async (model) => ({ verified: true, model_id: model.model_id, status: "failed" }),
  });
  const { watcher } = fixture({
    verifyModelHealth: async (model) => ({ verified: true, model_id: model.model_id, status: "failed" }),
  });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "provider/model-a" }),
    (error) => error.code === "MODEL_HEALTH_CHECK_FAILED",
  );
  assert.equal(events.length, 0);
});

test("machine signing key must be explicitly verified as machine", async () => {
  const { watcher, events } = fixture({
    verifyMachineKey: async () => ({ verified: true, key_class: "owner", key_id: "owner-key" }),
  });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "provider/model-a" }),
    (error) => error.code === "MACHINE_SIGNING_KEY_NOT_VERIFIED",
  );
  assert.equal(events.length, 0);
});

test("SCAR durability failure blocks route before inference", async () => {
  const scar = {
    durable: true,
    async record() { throw Object.assign(new Error("disk unavailable"), { code: "EIO" }); },
    async verifyChain() { return false; },
  };
  const { watcher } = fixture({ scar });
  let inferenceCalled = false;
  const infer = createGovernedInference({
    watcher,
    infer: async () => { inferenceCalled = true; return "must not run"; },
  });
  await assert.rejects(
    infer({ ...TASK, modelId: "provider/model-a" }),
    (error) => error.code === "SCAR_DURABLE_RECORD_FAILED" &&
      error.details.recovery.includes("retry SCAR durability"),
  );
  assert.equal(inferenceCalled, false);
});

test("SCAR chain must verify before route is returned", async () => {
  const scar = {
    durable: true,
    async record() { return { event_hash: HASH, signature: "signed" }; },
    async verifyChain() { return false; },
  };
  const { watcher } = fixture({ scar });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "provider/model-a" }),
    (error) => error.code === "SCAR_CHAIN_VERIFICATION_FAILED",
  );
});

test("company fallback requires offline condition and a verified immutable approval record", async () => {
  const policy = {
    policy_id: "company-fallback",
    policy_version: "2.1.0",
    approval_id: "approval-77",
    approved_by: "release-authority",
    approved_at_utc: "2026-12-12T10:30:00Z",
    condition: "provider_registry_unreachable",
    models: new Map([["company/fallback-1", {
      model_id: "company/fallback-1",
      provider_id: "company-owned",
      owner: "company",
      status: "available",
    }]]),
  };
  const { watcher, events } = fixture({
    fallbackPolicy: policy,
    verifyFallbackApproval: async (record) => ({
      verified: true,
      approval_id: record.approval_id,
      approved_by: record.approved_by,
      approved_at_utc: record.approved_at_utc,
    }),
  });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "company/fallback-1", offlineCondition: false }),
    (error) => error.code === "MODEL_NOT_AVAILABLE",
  );
  const result = await watcher.select({
    ...TASK,
    requestedModelId: "company/fallback-1",
    offlineCondition: true,
  });
  assert.equal(result.route_class, "company_fallback");
  assert.equal(events[0].fallback_approval.approval_id, "approval-77");
  assert.equal(events[0].fallback_approval.approved_at_utc, "2026-12-12T10:30:00Z");
});

test("fallback cannot invent or backfill an approval timestamp", () => {
  assert.throws(
    () => validateFallbackPolicy({
      policy_id: "p",
      policy_version: "1",
      approval_id: "a",
      approved_by: "owner",
      condition: "offline",
    }),
    (error) => error.code === "FALLBACK_APPROVAL_INCOMPLETE" ||
      error.code === "FALLBACK_APPROVAL_TIMESTAMP_INVALID",
  );
});

test("fallback requires independent verification of approval provenance", async () => {
  const policy = {
    policy_id: "p",
    policy_version: "1",
    approval_id: "a",
    approved_by: "owner",
    approved_at_utc: "2026-12-12T10:30:00Z",
    condition: "offline",
    models: new Map([["company/fallback-1", {
      model_id: "company/fallback-1",
      owner: "company",
      status: "available",
    }]]),
  };
  const { watcher, events } = fixture({
    fallbackPolicy: policy,
    verifyFallbackApproval: async () => ({ verified: false }),
  });
  await assert.rejects(
    watcher.select({ ...TASK, requestedModelId: "company/fallback-1", offlineCondition: true }),
    (error) => error.code === "FALLBACK_APPROVAL_NOT_VERIFIED",
  );
  assert.equal(events.length, 0);
});
