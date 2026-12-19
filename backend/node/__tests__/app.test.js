"use strict";

const fs = require("fs");
const http = require("http");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { PQCProvider } = require("../pqc-provider");
const { canonicalJson } = require("../state-store");

const root = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-api-test-"));
const statePath = path.join(root, "state.json");
const keyDir = path.join(root, "keys");
const evidencePath = path.join(root, "evidence.jsonl");
const testPqc = new PQCProvider();
const gateOneKeyPair = testPqc.generateKeyPair();

process.env.DEVASSIST_STATE_PATH = statePath;
process.env.DEVASSIST_PQC_KEY_DIR = keyDir;
process.env.DEVASSIST_EVIDENCE_PATH = evidencePath;
process.env.GATEONE_AUTHORIZATION_PUBLIC_KEY_B64 = gateOneKeyPair.publicKey.toString("base64");
delete process.env.DEVASSIST_INFERENCE_URL;

const app = require("../index");

function makeReceipt(binding, identityId = "owner:test") {
  const issued = new Date();
  const expires = new Date(issued.getTime() + 60000);
  const unsigned = {
    schema_version: "sovereignty.gate.authorization.v2",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    issuer: "gateone",
    audiences: ["devassist420"],
    task_id: binding.task_id,
    task_digest: binding.task_digest,
    authorization_id: "test-auth-" + crypto.randomUUID(),
    allowed: true,
    identity_id: identityId,
    capability_id: binding.capability,
    scopes: [binding.scope],
    policy_hash: "a".repeat(128),
    provenance_sequence: 1,
    issued_at: issued.toISOString(),
    expires_at: expires.toISOString(),
  };
  const digest = testPqc.hash(Buffer.from(canonicalJson(unsigned), "utf8"));
  const signature = testPqc.sign(Buffer.from(digest, "hex"), gateOneKeyPair.secretKey);
  const receipt = { ...unsigned, digest, signature_b64: signature.toString("base64") };
  return Buffer.from(JSON.stringify(receipt), "utf8").toString("base64url");
}

function receiptHeader(binding, identityId) {
  return { "X-GateOne-Authorization-Receipt": makeReceipt(binding, identityId) };
}

function request(method, pathname, payload, headers = {}) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, () => {
      const { port } = server.address();
      const body = payload === undefined || payload === null ? null : JSON.stringify(payload);
      const requestHeaders = { ...headers };
      if (body !== null) {
        requestHeaders["Content-Type"] = "application/json";
        requestHeaders["Content-Length"] = Buffer.byteLength(body);
      }
      const req = http.request(
        { host: "127.0.0.1", port, path: pathname, method, headers: requestHeaders },
        (res) => {
          let data = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => { data += chunk; });
          res.on("end", () => {
            server.close(() => resolve({
              statusCode: res.statusCode,
              body: data ? JSON.parse(data) : null,
            }));
          });
        },
      );
      req.on("error", (error) => server.close(() => reject(error)));
      if (body !== null) req.write(body);
      req.end();
    });
  });
}

describe("backend API with GateOne v2 receipts", () => {
  afterAll(() => {
    fs.rmSync(root, { recursive: true, force: true });
    for (const name of [
      "DEVASSIST_STATE_PATH", "DEVASSIST_PQC_KEY_DIR", "DEVASSIST_EVIDENCE_PATH",
      "GATEONE_AUTHORIZATION_PUBLIC_KEY_B64", "DEVASSIST_INFERENCE_URL",
    ]) delete process.env[name];
  });

  test("serves health checks with the real PQC profile", async () => {
    const response = await request("GET", "/api/v1/health");
    expect(response.statusCode).toBe(200);
    expect(response.body).toMatchObject({
      status: "healthy",
      version: "4.2.0",
      localFirst: true,
      pqc_provider: {
        provider: "liboqs-python",
        mldsa87_enabled: true,
        mlkem768_enabled: true,
        slh_dsa_enabled: true,
        hash_algorithm: "BLAKE3-512",
      },
      gateone_verifier_configured: true,
    });
  });

  test("chat inference requires a task-bound GateOne receipt before provider dispatch", async () => {
    const body = {
      message: "hello",
      deviceId: "550e8400-e29b-41d4-a716-446655440000",
      timestamp: Date.now(),
    };
    const task = await request("POST", "/api/v1/chat/authorization-task", body);
    expect(task.statusCode).toBe(200);
    const denied = await request("POST", "/api/v1/chat", { ...body, ...task.body });
    expect(denied.statusCode).toBe(403);
    expect(denied.body.code).toBe("GATE_AUTHORIZATION_REQUIRED");

    const authorized = await request(
      "POST", "/api/v1/chat", { ...body, ...task.body }, receiptHeader(task.body),
    );
    expect(authorized.statusCode).toBe(503);
    expect(authorized.body).toMatchObject({
      error: "Inference unavailable",
      code: "INFERENCE_PROVIDER_NOT_CONFIGURED",
      authorization: { decision: "GATEONE_AUTHORIZED" },
      network_accessed: false,
    });
  });

  test("chat overrides remain request-scoped after GateOne authorization", async () => {
    const body = {
      messages: [{ role: "user", content: "hello" }],
      max_tokens: 256,
      runtimeMode: "hybrid",
      stream: false,
      context: {},
    };
    const task = await request("POST", "/api/v1/chat/authorization-task", body);
    expect(task.statusCode).toBe(200);
    const response = await request(
      "POST", "/api/v1/chat", { ...body, ...task.body }, receiptHeader(task.body),
    );
    expect(response.statusCode).toBe(503);
    expect(response.body.code).toBe("INFERENCE_PROVIDER_NOT_CONFIGURED");

    const report = await request("GET", "/api/v1/security/report");
    expect(report.statusCode).toBe(200);
    expect(report.body).toMatchObject({ runtimeMode: "offline", maxTokens: 2048, localFirst: true });
  });

  test("rejects invalid chat payloads before authorization", async () => {
    const response = await request("POST", "/api/v1/chat", { message: "" });
    expect(response.statusCode).toBe(400);
    expect(response.body.error).toBe("Validation failed");
  });

  test("security report identifies ML-DSA-87 and BLAKE3-512, not HMAC signing", async () => {
    const response = await request("GET", "/api/v1/security/report");
    expect(response.statusCode).toBe(200);
    expect(response.body).toMatchObject({ localFirst: true, runtimeMode: "offline", maxTokens: 2048 });
    expect(response.body.signature.algorithm).toBe("ML-DSA-87");
    expect(response.body.signature.hashAlgorithm).toBe("BLAKE3-512");
  });

  test("memory create, read, and delete require task-bound GateOne receipts", async () => {
    const createBody = { content: "owner note", kind: "text" };
    const createTask = await request("POST", "/api/v1/memory/authorization-task", createBody);
    expect(createTask.statusCode).toBe(200);

    const deniedCreate = await request("POST", "/api/v1/memory", { ...createBody, ...createTask.body });
    expect(deniedCreate.statusCode).toBe(403);
    expect(deniedCreate.body.code).toBe("GATE_AUTHORIZATION_REQUIRED");

    const created = await request(
      "POST", "/api/v1/memory", { ...createBody, ...createTask.body }, receiptHeader(createTask.body),
    );
    expect(created.statusCode).toBe(201);
    const entry = created.body.memory;
    expect(entry.signature_algorithm).toBe("ML-DSA-87");
    expect(entry.hash_algorithm).toBe("BLAKE3-512");

    const readTask = await request("GET", "/api/v1/memory/authorization-task");
    const listed = await request("GET", "/api/v1/memory", null, receiptHeader(readTask.body));
    expect(listed.statusCode).toBe(200);
    expect(listed.body.memory).toHaveLength(1);

    const deleteTask = await request("GET", "/api/v1/memory/" + entry.id + "/delete-task");
    const deleteHeaders = receiptHeader(deleteTask.body);
    const noConfirmation = await request("DELETE", "/api/v1/memory/" + entry.id, null, deleteHeaders);
    expect(noConfirmation.statusCode).toBe(403);
    expect(noConfirmation.body.code).toBe("MEMORY_DELETE_CONFIRMATION_REQUIRED");

    const deleted = await request(
      "DELETE", "/api/v1/memory/" + entry.id, null,
      { ...deleteHeaders, "X-DevAssist-Confirm-Delete": "true" },
    );
    expect(deleted.statusCode).toBe(204);
  });
});
