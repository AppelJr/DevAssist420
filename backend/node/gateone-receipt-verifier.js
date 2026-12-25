"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");

const MAX_INPUT_BYTES = 131072;
const MAX_OUTPUT_BYTES = 16384;
const DEFAULT_TIMEOUT_MS = 5000;

function verifierError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

/**
 * Reuse GateOne's existing ML-DSA-87 receipt verifier CLI.
 * The key, trust database, and liboqs paths are process configuration only;
 * none are accepted from the HTTP request.
 */
function createGateOneReceiptVerifier(options = {}) {
  const pythonExecutable = options.pythonExecutable || process.env.GATEONE_PYTHON || process.env.PYTHON || "python3";
  const rootValue = options.repoRoot || process.env.GATEONE_REPO_ROOT;
  const scriptValue = options.scriptPath || process.env.GATEONE_RECEIPT_VERIFIER_PATH;
  const timeoutMs = Number.isSafeInteger(options.timeoutMs) ? options.timeoutMs : DEFAULT_TIMEOUT_MS;

  return async function verifyGateOneReceipt(receipt, binding) {
    if (!rootValue) {
      throw verifierError("GATEONE_VERIFIER_NOT_CONFIGURED", "GATEONE_REPO_ROOT is not configured");
    }
    if (!binding || typeof binding !== "object") {
      throw verifierError("GATEONE_BINDING_INVALID", "GateOne receipt binding is missing");
    }

    let repoRoot;
    let scriptPath;
    try {
      repoRoot = fs.realpathSync(path.resolve(rootValue));
      const candidate = scriptValue
        ? (path.isAbsolute(scriptValue) ? scriptValue : path.resolve(repoRoot, scriptValue))
        : path.join(repoRoot, "scripts", "verify_authorization_receipt.py");
      const stat = fs.lstatSync(candidate);
      if (!stat.isFile() || stat.isSymbolicLink()) {
        throw new Error("GateOne verifier must be a regular, non-symlink file");
      }
      scriptPath = fs.realpathSync(candidate);
      const relative = path.relative(repoRoot, scriptPath);
      if (!relative || relative.startsWith("..") || path.isAbsolute(relative)) {
        throw new Error("GateOne verifier path must remain inside GATEONE_REPO_ROOT");
      }
    } catch {
      throw verifierError("GATEONE_VERIFIER_NOT_CONFIGURED", "GateOne verifier script or repository root is unavailable");
    }

    const request = {
      receipt,
      task_envelope: binding.task_envelope,
      task_payload: binding.task_payload,
      expected_task_id: binding.expected_task_id,
      expected_task_digest: binding.expected_task_digest,
      expected_capability_id: binding.expected_capability_id,
      expected_audience: binding.expected_audience,
    };
    let input;
    try {
      input = Buffer.from(JSON.stringify(request), "utf8");
    } catch {
      throw verifierError("GATEONE_BINDING_INVALID", "GateOne verification input is not serializable");
    }
    if (input.length > MAX_INPUT_BYTES) {
      throw verifierError("GATEONE_INPUT_TOO_LARGE", "GateOne verification input exceeds the bounded size");
    }

    const pythonPath = [
      path.join(repoRoot, "src"),
      repoRoot,
      process.env.PYTHONPATH,
    ].filter(Boolean).join(path.delimiter);
    const env = { ...process.env, PYTHONPATH: pythonPath };

    return new Promise((resolve, reject) => {
      let settled = false;
      let stdout = Buffer.alloc(0);
      let stderrBytes = 0;
      const child = spawn(pythonExecutable, [scriptPath], {
        cwd: repoRoot,
        env,
        shell: false,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      });

      const finish = (error, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error) reject(error);
        else resolve(value);
      };

      const timer = setTimeout(() => {
        child.kill();
        finish(verifierError("GATEONE_VERIFIER_TIMEOUT", "GateOne receipt verification timed out"));
      }, timeoutMs);
      if (typeof timer.unref === "function") timer.unref();

      child.stdout.on("data", (chunk) => {
        stdout = Buffer.concat([stdout, chunk]);
        if (stdout.length > MAX_OUTPUT_BYTES) {
          child.kill();
          finish(verifierError("GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier output exceeded the bounded size"));
        }
      });
      child.stderr.on("data", (chunk) => {
        stderrBytes += chunk.length;
        if (stderrBytes > MAX_OUTPUT_BYTES) {
          child.kill();
          finish(verifierError("GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier diagnostics exceeded the bounded size"));
        }
      });
      child.on("error", () => {
        finish(verifierError("GATEONE_VERIFIER_UNAVAILABLE", "Unable to start the GateOne verifier process"));
      });
      child.on("close", (code) => {
        if (settled) return;
        let result;
        try {
          result = JSON.parse(stdout.toString("utf8"));
        } catch {
          finish(verifierError("GATEONE_VERIFIER_OUTPUT_INVALID", "GateOne verifier returned invalid JSON"));
          return;
        }
        if (code !== 0 || result?.ok !== true || !result.claims || typeof result.claims !== "object") {
          const reason = typeof result?.reason_code === "string" ? result.reason_code : "GATEONE_RECEIPT_INVALID";
          finish(verifierError(reason, "GateOne rejected the authorization receipt"));
          return;
        }
        finish(null, result.claims);
      });
      child.stdin.on("error", () => {});
      child.stdin.end(input);
    });
  };
}

module.exports = { createGateOneReceiptVerifier };
