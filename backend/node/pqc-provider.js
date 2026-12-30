"use strict";
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

function writeKeyFile(filePath, data, mode) {
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, mode);
  try { fs.fchmodSync(fd, mode); fs.writeFileSync(fd, data); fs.fsyncSync(fd); }
  finally { fs.closeSync(fd); }
}

class PQCProvider {
  constructor({ pythonPath = process.env.DEVASSIST_PYTHON || "python3", workerPath } = {}) {
    this.pythonPath = pythonPath;
    this.workerPath = workerPath || path.join(__dirname, "..", "python", "pqc_worker.py");
  }

  run(op, args = {}) {
    const result = spawnSync(this.pythonPath, [this.workerPath], {
      input: JSON.stringify({ op, ...args }), encoding: "utf8", timeout: 30000,
      maxBuffer: 2 * 1024 * 1024, windowsHide: true,
      env: { ...process.env, PYTHONUNBUFFERED: "1" },
    });
    if (result.error) {
      const error = new Error(`liboqs PQC worker could not execute: ${result.error.message}`);
      error.code = "PQC_WORKER_EXECUTION_FAILED";
      error.cause = result.error.code;
      throw error;
    }
    let response;
    try { response = JSON.parse(result.stdout || ""); }
    catch { const error = new Error("liboqs PQC worker returned invalid output"); error.code = "PQC_WORKER_PROTOCOL_INVALID"; throw error; }
    if (result.status !== 0 || response.ok !== true) {
      const error = new Error("liboqs PQC operation failed closed");
      error.code = response.error_code || "PQC_WORKER_FAILED";
      error.reason = response.error_type || "provider_error"; throw error;
    }
    return response.result;
  }

  health() {
    const result = this.run("health");
    if (!result.mldsa87_enabled || !result.mlkem768_enabled || !result.slh_dsa_enabled) {
      const error = new Error("required liboqs algorithms are not enabled");
      error.code = "PQC_PROFILE_UNAVAILABLE"; throw error;
    }
    return result;
  }

  generateKeyPair() {
    const result = this.run("keygen_mldsa87");
    return { publicKey: Buffer.from(result.public_key_b64, "base64"), secretKey: Buffer.from(result.secret_key_b64, "base64") };
  }

  hash(data) {
    if (!Buffer.isBuffer(data)) throw new TypeError("PQC hash input must be a Buffer");
    return this.run("hash_blake3_512", { data_b64: data.toString("base64") }).digest_hex;
  }

  sign(message, secretKey) {
    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(secretKey)) throw new TypeError("PQC signing inputs must be Buffers");
    const result = this.run("sign_mldsa87", { message_b64: message.toString("base64"), secret_key_b64: secretKey.toString("base64") });
    return Buffer.from(result.signature_b64, "base64");
  }

  verify(message, signature, publicKey) {
    if (![message, signature, publicKey].every(Buffer.isBuffer)) throw new TypeError("PQC verification inputs must be Buffers");
    return this.run("verify_mldsa87", {
      message_b64: message.toString("base64"), signature_b64: signature.toString("base64"),
      public_key_b64: publicKey.toString("base64"),
    }).verified === true;
  }

  verifyGateOneReceipt(receipt, expected, publicKeyB64) {
    if (!publicKeyB64) { const error = new Error("GateOne authorization public key is not configured"); error.code = "GATEONE_VERIFIER_NOT_CONFIGURED"; throw error; }
    return this.run("verify_gate_receipt_v2", { receipt, expected, public_key_b64: publicKeyB64 }).claims || null;
  }

  loadOrCreateKeyPair(name, keyDir = process.env.DEVASSIST420_PQC_KEY_DIR || path.join(os.homedir(), ".config", "devassist420", "keys")) {
    if (!/^[a-z0-9-]{1,64}$/.test(name)) throw new TypeError("invalid PQC key name");
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
    if (fs.lstatSync(keyDir).isSymbolicLink()) throw new Error("PQC key directory must not be a symlink");
    fs.chmodSync(keyDir, 0o700);
    const privatePath = path.join(keyDir, `${name}.private.b64`);
    const publicPath = path.join(keyDir, `${name}.public.b64`);
    const hasPrivate = fs.existsSync(privatePath), hasPublic = fs.existsSync(publicPath);
    if (hasPrivate !== hasPublic) { const error = new Error("PQC keypair is incomplete; refusing to regenerate"); error.code = "PQC_KEYPAIR_INCOMPLETE"; throw error; }
    let pair;
    if (hasPrivate && hasPublic) {
      for (const file of [privatePath, publicPath]) {
        const info = fs.lstatSync(file);
        if (info.isSymbolicLink() || !info.isFile()) throw new Error("PQC key files must be regular non-symlink files");
      }
      const privateMode = fs.statSync(privatePath).mode & 0o777;
      const publicMode = fs.statSync(publicPath).mode & 0o777;
      if (privateMode !== 0o600 || (publicMode & 0o022) !== 0) { const error = new Error("PQC key file permissions are unsafe"); error.code = "PQC_KEY_PERMISSIONS_INVALID"; throw error; }
      pair = {
        secretKey: Buffer.from(fs.readFileSync(privatePath, "utf8").trim(), "base64"),
        publicKey: Buffer.from(fs.readFileSync(publicPath, "utf8").trim(), "base64"),
      };
    } else {
      if (process.env.NODE_ENV === "production") { const error = new Error("production PQC keypair must be provisioned by the owner"); error.code = "PQC_KEYPAIR_NOT_PROVISIONED"; throw error; }
      pair = this.generateKeyPair();
      writeKeyFile(privatePath, Buffer.from(pair.secretKey.toString("base64") + "\n"), 0o600);
      writeKeyFile(publicPath, Buffer.from(pair.publicKey.toString("base64") + "\n"), 0o644);
    }
    const challenge = Buffer.from(`DevAssist420 keypair self-check:${name}`, "utf8");
    if (!this.verify(challenge, this.sign(challenge, pair.secretKey), pair.publicKey)) { const error = new Error("PQC keypair self-verification failed"); error.code = "PQC_KEYPAIR_MISMATCH"; throw error; }
    pair.fingerprint = this.hash(pair.publicKey);
    pair.privatePath = privatePath;
    pair.publicPath = publicPath;
    return pair;
  }
}
module.exports = { PQCProvider };
