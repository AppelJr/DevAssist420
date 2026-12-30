"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const PIPELINE_SLOT_COUNT = 60;
const MAX_ACTIVE_LANES = 12;
const REMOTE_LEASE_TTL_MS = 180_000;
const PIPELINE_REGISTRY = Object.freeze(Array.from({ length: PIPELINE_SLOT_COUNT }, (_, index) => Object.freeze({
  pipeline_id: `pipeline-${String(index + 1).padStart(3, "0")}`,
  state: "CLOSED",
  configuration: "UNCONFIGURED",
  adapter_id: null,
  provider_lane_id: null,
})));

function controlError(code, message, statusCode = 503) {
  const error = new Error(message);
  error.code = code;
  error.statusCode = statusCode;
  return error;
}

function validReference(value) {
  return typeof value === "string" && value.length >= 1 && value.length <= 256 &&
    /^[A-Za-z0-9._:-]+$/.test(value);
}

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    if (error.code === "EPERM") return true;
    throw error;
  }
}

class ParallelLaneSemaphore {
  constructor({ storageDir, remoteLeaseTtlMs = REMOTE_LEASE_TTL_MS, pipelineRegistry = PIPELINE_REGISTRY } = {}) {
    if (typeof storageDir !== "string" || !storageDir.trim()) {
      throw controlError("PARALLEL_STORAGE_PATH_REQUIRED", "Parallel lane storage path is required");
    }
    if (!Number.isSafeInteger(remoteLeaseTtlMs) || remoteLeaseTtlMs < 60_000 || remoteLeaseTtlMs > 600_000) {
      throw controlError("PARALLEL_LEASE_TTL_INVALID", "Remote lease TTL must be between 60 and 600 seconds");
    }
    this.storageDir = path.resolve(storageDir);
    this.remoteLeaseTtlMs = remoteLeaseTtlMs;
    if (!Array.isArray(pipelineRegistry) || pipelineRegistry.length < 1) {
      throw controlError("PIPELINE_REGISTRY_INVALID", "A non-empty pipeline registry is required");
    }
    this.pipelineRegistry = pipelineRegistry;
    fs.mkdirSync(this.storageDir, { recursive: true, mode: 0o700 });
    const stat = fs.lstatSync(this.storageDir);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw controlError("PARALLEL_STORAGE_PATH_UNSAFE", "Parallel lane storage must be a real directory");
    }
  }

  _leasePath(slot) {
    return path.join(this.storageDir, `lane-${String(slot).padStart(2, "0")}.json`);
  }

  _removeIfStale(filePath) {
    let stat;
    try {
      stat = fs.lstatSync(filePath);
    } catch (error) {
      if (error.code === "ENOENT") return true;
      throw error;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw controlError("PARALLEL_LEASE_PATH_UNSAFE", "Parallel lane lease must be a regular non-symlink file");
    }

    let lease;
    try {
      lease = JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch {
      if (Date.now() - stat.mtimeMs <= 10_000) return false;
      fs.unlinkSync(filePath);
      return true;
    }

    if (!Number.isSafeInteger(lease.pid) || lease.pid < 1 ||
        typeof lease.hostname !== "string" ||
        !Number.isSafeInteger(lease.acquired_at_ms)) {
      if (Date.now() - stat.mtimeMs <= 10_000) return false;
      fs.unlinkSync(filePath);
      return true;
    }

    if (lease.hostname === os.hostname()) {
      if (processIsAlive(lease.pid)) return false;
      fs.unlinkSync(filePath);
      return true;
    }

    if (Date.now() - lease.acquired_at_ms > this.remoteLeaseTtlMs) {
      fs.unlinkSync(filePath);
      return true;
    }
    return false;
  }

  acquire({ sessionRef, taskId, invocationRef, authorizationId, pipelineId } = {}) {
    if (!validReference(sessionRef) || !validReference(taskId) ||
        !validReference(invocationRef) || !validReference(authorizationId)) {
      throw controlError("PARALLEL_TASK_BINDING_REQUIRED", "Session, task, invocation, and authorization bindings are required");
    }
    if (!validReference(pipelineId)) {
      throw controlError("PIPELINE_ID_REQUIRED", "A GateOne task-bound pipeline_id is required", 403);
    }
    const pipeline = this.pipelineRegistry.find((item) => item.pipeline_id === pipelineId);
    if (!pipeline) throw controlError("PIPELINE_UNKNOWN", "The requested pipeline_id is not registered", 403);
    if (pipeline.state !== "CLOSED" || pipeline.configuration !== "CONFIGURED" ||
        typeof pipeline.adapter_id !== "string" || !pipeline.adapter_id ||
        typeof pipeline.provider_lane_id !== "string" || !pipeline.provider_lane_id) {
      throw controlError("PIPELINE_NOT_CONFIGURED", "The registered pipeline is closed or lacks an owner-approved adapter binding", 403);
    }

    for (let slot = 1; slot <= MAX_ACTIVE_LANES; slot += 1) {
      const filePath = this._leasePath(slot);
      const lease = {
        schema_version: "sovereignty.parallel-lane-lease/1",
        lease_id: crypto.randomUUID(),
        slot,
        pid: process.pid,
        hostname: os.hostname(),
        acquired_at_ms: Date.now(),
        session_ref: sessionRef,
        task_id: taskId,
        invocation_ref: invocationRef,
        authorization_id: authorizationId,
        pipeline_id: pipelineId,
      };
      let fd;
      try {
        const noFollow = fs.constants.O_NOFOLLOW || 0;
        fd = fs.openSync(filePath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | noFollow, 0o600);
        const bytes = Buffer.from(JSON.stringify(lease) + "\n", "utf8");
        const written = fs.writeSync(fd, bytes);
        if (written !== bytes.length) throw controlError("PARALLEL_LEASE_SHORT_WRITE", "Parallel lane lease write was incomplete");
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = undefined;
        let released = false;
        return {
          slot,
          lease_id: lease.lease_id,
          release: () => {
            if (released) return;
            const current = this._readLease(filePath);
            if (!current) {
              released = true;
              return;
            }
            if (current.lease_id !== lease.lease_id) {
              throw controlError("PARALLEL_LEASE_OWNERSHIP_MISMATCH", "Refusing to release a lane lease owned by another invocation");
            }
            fs.unlinkSync(filePath);
            released = true;
          },
        };
      } catch (error) {
        if (fd !== undefined) {
          try { fs.closeSync(fd); } catch {}
          try { fs.unlinkSync(filePath); } catch {}
        }
        if (error.code !== "EEXIST") throw error;
        if (this._removeIfStale(filePath)) {
          slot -= 1;
        }
      }
    }

    throw controlError("PARALLEL_CAPACITY_EXHAUSTED", "All 12 Parallel-12 execution lanes are occupied", 429);
  }

  _readLease(filePath) {
    try {
      const stat = fs.lstatSync(filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) {
        throw controlError("PARALLEL_LEASE_PATH_UNSAFE", "Parallel lane lease must be a regular non-symlink file");
      }
      return JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch (error) {
      if (error.code === "ENOENT") return null;
      throw error;
    }
  }

  _activeLeaseRecords() {
    const records = [];
    for (let slot = 1; slot <= MAX_ACTIVE_LANES; slot += 1) {
      const filePath = this._leasePath(slot);
      if (this._removeIfStale(filePath)) continue;
      const lease = this._readLease(filePath);
      if (lease) records.push(lease);
    }
    return records;
  }

  activeCount() {
    return this._activeLeaseRecords().length;
  }

  report() {
    const configured = this.pipelineRegistry.filter((item) =>
      item.configuration === "CONFIGURED" && item.adapter_id && item.provider_lane_id
    ).length;
    const activeLeases = this._activeLeaseRecords();
    const activePipelines = new Set(activeLeases.map((lease) => lease.pipeline_id));
    return {
      registered_pipeline_slots: this.pipelineRegistry.length,
      configured_pipeline_slots: configured,
      closed_pipeline_slots: this.pipelineRegistry.filter((item) => item.state === "CLOSED").length,
      active_pipeline_slots: activePipelines.size,
      max_active_lanes: MAX_ACTIVE_LANES,
      active_lanes: activeLeases.length,
      pipeline_state: activeLeases.length ? "TASK_SCOPED_ACTIVE" : "ALL_CLOSED_OR_UNCONFIGURED",
      pipeline_ids: { first: this.pipelineRegistry[0]?.pipeline_id || null, last: this.pipelineRegistry[this.pipelineRegistry.length - 1]?.pipeline_id || null },
    };
  }
}

module.exports = {
  PIPELINE_SLOT_COUNT,
  MAX_ACTIVE_LANES,
  PIPELINE_REGISTRY,
  ParallelLaneSemaphore,
};
