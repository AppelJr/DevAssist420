"use strict";

const crypto = require("crypto");

function createShortcutRoute({ logger }) {
  return (req, res) => {
    const requestId = crypto.randomUUID();
    logger.warn("shortcut_execution_denied", {
      request_id: requestId,
      outcome: "denied",
      reason: "GATEONE_VERIFIER_UNAVAILABLE",
    });
    return res.status(503).json({
      request_id: requestId,
      status: "blocked",
      error: "Shortcut execution denied: no cryptographic GateOne receipt verifier is configured.",
      code: "GATEONE_VERIFIER_UNAVAILABLE",
      network_accessed: false,
    });
  };
}

module.exports = { createShortcutRoute };
