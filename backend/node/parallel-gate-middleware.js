"use strict";

/**
 * Fail-closed middleware for routes that perform Parallel-12 work.
 * The trusted Gate adapter must attach a verified, task-bound authorization
 * receipt to req.sovereigntyAuthorization. This module never mints receipts.
 */
function requireParallelGateAuthorization(req, res, next) {
  const receipt = req.sovereigntyAuthorization;
  const taskId = req.body && req.body.taskId;
  if (!receipt || typeof receipt.isValidFor !== "function" ||
      typeof taskId !== "string" || taskId.length === 0 ||
      receipt.isValidFor(taskId) !== true) {
    return res.status(403).json({
      error: "Parallel execution denied",
      code: "GATE_AUTHORIZATION_REQUIRED"
    });
  }
  req.parallelTaskId = taskId;
  return next();
}

module.exports = { requireParallelGateAuthorization };
