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
  constructor({ storageDir, remoteLeaseTtlMs = REMOTE_LEASE_TTL_MS } = {}) {
    if (typeof storageDir !== "string" || !storageDir.trim()) {
      throw controlError("PARALLEL_STORAGE_PATH_REQUIRED", "Parallel lane storage path is required");
    }
    if (!Number.isSafeInteger(remoteLeaseTtlMs) || remoteLeaseTtlMs < 60_000 || remoteLeaseTtlMs > 600_000) {
      throw controlError("PARALLEL_LEASE_TTL_INVALID", "Remote lease TTL must be between 60 and 600 seconds");
    }
    this.storageDir = path.resolve(storageDir);
    this.remoteLeaseTtlMs = remoteLeaseTtlMs;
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

  acquire({ sessionRef, taskId, invocationRef, authorizationId } = {}) {
    if (!validReference(sessionRef) || !validReference(taskId) ||
        !validReference(invocationRef) || !validReference(authorizationId)) {
      throw controlError("PARALLEL_TASK_BINDING_REQUIRED", "Session, task, invocation, and authorization bindings are required");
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

  activeCount() {
    let active = 0;
    for (let slot = 1; slot <= MAX_ACTIVE_LANES; slot += 1) {
      const filePath = this._leasePath(slot);
      if (!this._removeIfStale(filePath)) active += 1;
    }
    return active;
  }

  report() {
    return {
      registered_pipeline_slots: PIPELINE_SLOT_COUNT,
      configured_pipeline_slots: PIPELINE_REGISTRY.filter((item) => item.configuration !== "UNCONFIGURED").length,
      closed_pipeline_slots: PIPELINE_REGISTRY.filter((item) => item.state === "CLOSED").length,
      active_pipeline_slots: 0,
      max_active_lanes: MAX_ACTIVE_LANES,
      active_lanes: this.activeCount(),
      pipeline_state: "ALL_UNCONFIGURED_AND_CLOSED",
      pipeline_ids: { first: "pipeline-001", last: "pipeline-060" },
    };
  }
}

module.exports = {
  PIPELINE_SLOT_COUNT,
  MAX_ACTIVE_LANES,
  PIPELINE_REGISTRY,
  ParallelLaneSemaphore,
};
