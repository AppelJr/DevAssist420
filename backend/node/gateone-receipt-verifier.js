"use strict";

const path = require("node:path");
const { spawn } = require("node:child_process");

const MAX_INPUT_BYTES = 131072;
const MAX_OUTPUT_BYTES = 65536;

function verifierError(code) {
  const error = new Error(code);
  error.code = code;
  return error;
}

function normalizeTaskDigest(value) {
  if (typeof value !== "string") return null;
  if (/^[0-9a-f]{128}$/.test(value)) return value;
  const prefix = "blake3-512:";
  if (value.startsWith(prefix) && /^[0-9a-f]{128}$/.test(value.slice(prefix.length))) {
    return value.slice(prefix.length);
  }
  return null;
}

/**
 * Create a local GateOne verifier adapter.
 *
 * The only transport is a fixed Python executable and fixed script path using
 * stdin/stdout. No shell is used. Public verification material is process
 * configuration; no private key is read or passed to the child.
 */
function createGateOneReceiptVerifier(options = {}) {
  const gateOneRoot = options.gateOneRoot || process.env.GATEONE_ROOT;
  const python = options.python || process.env.GATEONE_PYTHON || "python3";
  const publicKeyB64 = options.publicKeyB64 || process.env.GATEONE_MLDSA87_PUBLIC_KEY_B64;
  const trustDbPath = options.trustDbPath || process.env.GATEONE_TRUST_DB_PATH;
  const oqsInstallPath = options.oqsInstallPath || process.env.OQS_INSTALL_PATH;
  const audience = options.audience || "devassist420";
  const timeoutMs = options.timeoutMs || 15000;
  const spawnProcess = options.spawnProcess || spawn;

  return async function verifyGateOneReceipt(receipt, expected) {
    if (!gateOneRoot || !publicKeyB64 || !trustDbPath || !oqsInstallPath) {
      throw verifierError("GATEONE_VERIFIER_NOT_CONFIGURED");
    }
    if (!expected || typeof expected !== "object" ||
        typeof expected.task_id !== "string" ||
        typeof expected.capability !== "string" ||
        !expected.capability ||
        !expected.task_envelope || typeof expected.task_envelope !== "object" ||
        !expected.task_payload || typeof expected.task_payload !== "object") {
      throw verifierError("GATEONE_TASK_BINDING_INVALID");
    }
    const digest = normalizeTaskDigest(expected.task_digest);
    if (!digest) throw verifierError("GATEONE_TASK_DIGEST_INVALID");
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      throw verifierError("GATEONE_RECEIPT_MISSING");
    }

    const root = path.resolve(gateOneRoot);
    const script = path.join(root, "scripts", "verify_authorization_receipt.py");
    const input = JSON.stringify({
      receipt,
      task_envelope: expected.task_envelope,
      task_payload: expected.task_payload,
      expected_task_id: expected.task_id,
      expected_task_digest: digest,
      expected_capability_id: expected.capability,
      expected_audience: audience,
    });
    if (Buffer.byteLength(input, "utf8") > MAX_INPUT_BYTES) {
      throw verifierError("GATEONE_VERIFIER_INPUT_TOO_LARGE");
    }

    const libPath = path.join(oqsInstallPath, "lib");
    const lib64Path = path.join(oqsInstallPath, "lib64");
    const env = {
      PATH: process.env.PATH || "/usr/bin:/bin",
      HOME: process.env.HOME || "/tmp",
      PYTHONPATH: path.join(root, "src"),
      PYTHONNOUSERSITE: "1",
      PYTHONDONTWRITEBYTECODE: "1",
      GATEONE_MLDSA87_PUBLIC_KEY_B64: publicKeyB64,
      GATEONE_TRUST_DB_PATH: trustDbPath,
      OQS_INSTALL_PATH: oqsInstallPath,
      LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH || [libPath, lib64Path].join(path.delimiter),
    };

    return new Promise((resolve, reject) => {
      let stdout = "";
      let settled = false;
      let timer;

      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        if (timer) clearTimeout(timer);
        if (error) reject(error);
        else resolve(value);
      };

      let child;
      try {
        child = spawnProcess(python, [script], {
          cwd: root,
          env,
          shell: false,
          windowsHide: true,
          stdio: ["pipe", "pipe", "pipe"],
        });
      } catch {
        finish(verifierError("GATEONE_VERIFIER_UNAVAILABLE"));
        return;
      }

      timer = setTimeout(() => {
        try { child.kill("SIGKILL"); } catch {}
        finish(verifierError("GATEONE_VERIFIER_TIMEOUT"));
      }, timeoutMs);

      child.stdout.on("data", (chunk) => {
        stdout += chunk.toString("utf8");
        if (Buffer.byteLength(stdout, "utf8") > MAX_OUTPUT_BYTES) {
          try { child.kill("SIGKILL"); } catch {}
          finish(verifierError("GATEONE_VERIFIER_OUTPUT_TOO_LARGE"));
        }
      });
      // Drain stderr to avoid child-process backpressure; never expose it to callers.
      child.stderr.on("data", () => {});
      child.on("error", () => finish(verifierError("GATEONE_VERIFIER_UNAVAILABLE")));
      child.on("close", (code) => {
        let result;
        try {
          result = JSON.parse(stdout.trim());
        } catch {
          finish(verifierError("GATEONE_VERIFIER_BAD_RESPONSE"));
          return;
        }
        if (code !== 0 || result.ok !== true || !result.claims ||
            result.claims.signature_verified !== true) {
          finish(verifierError(
            typeof result.reason_code === "string"
              ? result.reason_code
              : "GATEONE_RECEIPT_INVALID"
          ));
          return;
        }
        finish(null, result.claims);
      });
      child.stdin.on("error", () => finish(verifierError("GATEONE_VERIFIER_UNAVAILABLE")));
      child.stdin.end(input);
    });
  };
}

module.exports = {
  createGateOneReceiptVerifier,
  normalizeTaskDigest,
};
