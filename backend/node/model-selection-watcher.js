"use strict";

/**
 * Machine-side model selection watcher.
 *
 * Human authority is outside this module. This module governs only machine
 * routing and never treats provider output as a new owner instruction.
 * The live provider registry, live cache, and company fallback policy are
 * deliberately separate inputs.
 */

const UTC_RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const BLAKE3_512 = /^blake3-512:[0-9a-f]{128}$/;
const BLAKE3_TASK_DIGEST = /^(?:blake3-512:)?[0-9a-f]{128}$/;

function deny(code, details = {}) {
  const error = new Error(code);
  error.name = "ModelRoutingDenied";
  error.code = code;
  error.decision = "DENY";
  error.details = Object.freeze({ ...details });
  return error;
}

function exactModelId(value) {
  if (typeof value !== "string" || value.length === 0 || value.trim() !== value) {
    throw deny("MODEL_ID_INVALID");
  }
  return value;
}

function mapGet(source, key) {
  if (source instanceof Map) return source.get(key);
  if (source && typeof source === "object" && !Array.isArray(source)) {
    return Object.prototype.hasOwnProperty.call(source, key) ? source[key] : undefined;
  }
  return undefined;
}

function validUtcTimestamp(value) {
  if (typeof value !== "string" || !UTC_RFC3339.test(value)) return false;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString().startsWith(value.slice(0, 19));
}

function validateFallbackPolicy(policy) {
  if (!policy || typeof policy !== "object") throw deny("FALLBACK_POLICY_MISSING");
  for (const field of ["policy_id", "policy_version", "approval_id", "approved_by"]) {
    if (typeof policy[field] !== "string" || !policy[field].trim()) {
      throw deny("FALLBACK_APPROVAL_INCOMPLETE", { missing: field });
    }
  }
  if (!validUtcTimestamp(policy.approved_at_utc)) {
    throw deny("FALLBACK_APPROVAL_TIMESTAMP_INVALID");
  }
  if (typeof policy.condition !== "string" || !policy.condition.trim()) {
    throw deny("FALLBACK_CONDITION_MISSING");
  }
}

function createModelSelectionWatcher({
  liveRegistry,
  liveCache,
  fallbackPolicy,
  verifyModelHealth,
  verifyFallbackApproval,
  verifyMachineKey,
  signMachineEvent,
  scar,
  clock = () => new Date(),
}) {
  if (!liveRegistry || !liveCache) throw new TypeError("live registry and live cache are required separately");
  for (const [name, fn] of Object.entries({
    verifyModelHealth,
    verifyFallbackApproval,
    verifyMachineKey,
    signMachineEvent,
  })) {
    if (typeof fn !== "function") throw new TypeError(name + " verifier is required");
  }
  if (!scar || scar.durable !== true || typeof scar.record !== "function" ||
      typeof scar.verifyChain !== "function") {
    throw new TypeError("durable SCAR record() and verifyChain() are required");
  }

  async function recordBeforeRoute(event) {
    const machineKey = await verifyMachineKey();
    if (!machineKey || machineKey.verified !== true || machineKey.key_class !== "machine" ||
        typeof machineKey.key_id !== "string" || !machineKey.key_id) {
      throw deny("MACHINE_SIGNING_KEY_NOT_VERIFIED");
    }

    const signedEvent = await signMachineEvent(event, machineKey);
    if (!signedEvent || typeof signedEvent.signature !== "string" || !signedEvent.signature) {
      throw deny("MACHINE_EVENT_SIGNATURE_MISSING");
    }

    let receipt;
    try {
      receipt = await scar.record({
        ...event,
        machine_key_id: machineKey.key_id,
        machine_signature: signedEvent.signature,
      });
    } catch (error) {
      throw deny("SCAR_DURABLE_RECORD_FAILED", {
        cause: error && (error.code || error.name || "SCAR_RECORD_ERROR"),
        recovery: "retain the failed routing event and retry SCAR durability verification before routing",
      });
    }

    if (!receipt || typeof receipt.event_hash !== "string" ||
        !BLAKE3_512.test(receipt.event_hash) ||
        typeof receipt.signature !== "string" || !receipt.signature) {
      throw deny("SCAR_SIGNED_RECEIPT_INVALID");
    }
    let verified;
    try {
      verified = await scar.verifyChain();
    } catch (error) {
      throw deny("SCAR_CHAIN_VERIFICATION_FAILED", {
        cause: error && (error.code || error.name || "SCAR_VERIFY_ERROR"),
      });
    }
    if (verified !== true) throw deny("SCAR_CHAIN_VERIFICATION_FAILED");
    return { receipt, machine_key_id: machineKey.key_id };
  }

  async function select({ requestedModelId, taskId, taskDigest, offlineCondition = false }) {
    const requestedId = exactModelId(requestedModelId);
    if (typeof taskId !== "string" || !taskId.trim() ||
        typeof taskDigest !== "string" || !BLAKE3_TASK_DIGEST.test(taskDigest)) {
      throw deny("TASK_BINDING_REQUIRED");
    }

    // The cache may accelerate lookup, but it cannot advertise a model that
    // the live registry does not currently publish.
    const registryEntry = mapGet(liveRegistry, requestedId);
    const cacheEntry = mapGet(liveCache, requestedId);
    let selected = registryEntry;
    let routeClass = "live";
    let fallbackEvidence = null;

    if (!registryEntry || registryEntry.model_id !== requestedId ||
        registryEntry.status !== "available") {
      if (offlineCondition !== true) throw deny("MODEL_NOT_AVAILABLE", { model_id: requestedId });
      validateFallbackPolicy(fallbackPolicy);
      const approval = await verifyFallbackApproval(fallbackPolicy);
      if (!approval || approval.verified !== true ||
          approval.approval_id !== fallbackPolicy.approval_id ||
          approval.approved_by !== fallbackPolicy.approved_by ||
          approval.approved_at_utc !== fallbackPolicy.approved_at_utc) {
        throw deny("FALLBACK_APPROVAL_NOT_VERIFIED");
      }
      selected = mapGet(fallbackPolicy.models, requestedId);
      if (!selected || selected.model_id !== requestedId ||
          selected.owner !== "company" || selected.status !== "available") {
        throw deny("COMPANY_FALLBACK_MODEL_NOT_AVAILABLE", { model_id: requestedId });
      }
      routeClass = "company_fallback";
      fallbackEvidence = {
        policy_id: fallbackPolicy.policy_id,
        policy_version: fallbackPolicy.policy_version,
        approval_id: fallbackPolicy.approval_id,
        approved_by: fallbackPolicy.approved_by,
        approved_at_utc: fallbackPolicy.approved_at_utc,
        condition: fallbackPolicy.condition,
      };
    } else {
      if (!cacheEntry || cacheEntry.model_id !== requestedId ||
          cacheEntry.registry_version !== registryEntry.registry_version) {
        throw deny("LIVE_MODEL_CACHE_STALE", { model_id: requestedId });
      }
    }

    const health = await verifyModelHealth(selected);
    if (!health || health.verified !== true || health.model_id !== requestedId ||
        health.status !== "healthy") {
      throw deny("MODEL_HEALTH_CHECK_FAILED", { model_id: requestedId });
    }

    const event = {
      event_type: "MODEL_SELECTED",
      actor: "devassist420-machine-router",
      subject: "assistant_model_route",
      task_id: taskId,
      task_digest: taskDigest,
      requested_model_id: requestedId,
      selected_model_id: selected.model_id,
      route_class: routeClass,
      provider_id: selected.provider_id,
      registry_version: routeClass === "live" ? registryEntry.registry_version : null,
      cache_version: routeClass === "live" ? cacheEntry.cache_version : null,
      fallback_approval: fallbackEvidence,
      observed_at_utc: clock().toISOString(),
    };

    // No machine route is returned until the signed durable SCAR receipt
    // exists and the complete chain verifies.
    const recorded = await recordBeforeRoute(event);
    return Object.freeze({
      decision: "ALLOW",
      model: Object.freeze({ ...selected }),
      route_class: routeClass,
      event,
      scar_event_hash: recorded.receipt.event_hash,
      machine_key_id: recorded.machine_key_id,
    });
  }

  return Object.freeze({ select });
}

function createGovernedInference({ watcher, infer }) {
  if (!watcher || typeof watcher.select !== "function" || typeof infer !== "function") {
    throw new TypeError("watcher and inference function are required");
  }
  return async function governedInfer(request) {
    const route = await watcher.select({
      requestedModelId: request.modelId,
      taskId: request.taskId,
      taskDigest: request.taskDigest,
      offlineCondition: request.offlineCondition === true,
    });
    const response = await infer({ ...request, modelId: route.model.model_id });
    return Object.freeze({
      response,
      model_id: route.model.model_id,
      route_class: route.route_class,
      scar_event_hash: route.scar_event_hash,
    });
  };
}

module.exports = {
  createGovernedInference,
  createModelSelectionWatcher,
  validateFallbackPolicy,
  validUtcTimestamp,
};
