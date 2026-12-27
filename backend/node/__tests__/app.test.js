const fs = require("node:fs")
const http = require("node:http")
const os = require("node:os")
const path = require("node:path")

const { after, describe, test } = require("node:test")
const assert = require("node:assert/strict")

function assertMatch(actual, expected) {
  for (const [key, value] of Object.entries(expected)) assert.deepEqual(actual[key], value)
}

const statePath = path.join(os.tmpdir(), `devassist-state-${process.pid}.json`)
const scarPath = path.join(os.tmpdir(), `devassist-scar-${process.pid}.jsonl`)
const ulpaPath = path.join(os.tmpdir(), `devassist-ulpa-${process.pid}.jsonl`)
process.env.DEVASSIST_STATE_PATH = statePath
process.env.DEVASSIST_SCAR_PATH = scarPath
process.env.DEVASSIST_ULPA_PATH = ulpaPath
process.env.DEVASSIST_STATE_SECRET = "devassist-test-secret"
delete process.env.DEVASSIST_INFERENCE_URL

const app = require("../index")
let taskCounter = 0

function gateOnePayload(base = {}, options = {}) {
  taskCounter += 1
  const taskId = `test-task-${taskCounter}`
  const taskDigest = taskCounter.toString(16).padStart(128, "0")
  const capability = options.capability || "provider.inference"
  const capabilityId = options.capabilityId || `cap-${capability}`
  const target = options.target || "devassist420://chat"
  const intent = options.intent || "provider.inference"
  const scope = options.scope || "provider:inference"
  const taskEnvelope = {
    schema_version: "sovereignty.genesis.task-envelope.v3",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    envelope_id: taskId,
    digest: taskDigest,
    actor: "owner-test",
    intent,
    target,
    constraints: { scope: [scope] },
  }
  return {
    ...base,
    task_id: taskId,
    task_digest: taskDigest,
    capability_id: capabilityId,
    capability,
    target,
    intent,
    scope,
    task_envelope: taskEnvelope,
    task_payload: { operation: intent, target, capability_id: capabilityId, capability, scope, input: base },
    gateone_receipt: { receipt_id: `test-receipt-${taskCounter}` },
  }
}

app.locals.verifyGateOneReceipt = async (_receipt, binding) => ({
  signature_verified: true,
  hash_algorithm: "BLAKE3-512",
  signature_algorithm: "ML-DSA-87",
  issuer: "gateone",
  decision: "ALLOW",
  task_id: binding.expected_task_id,
  task_digest: binding.expected_task_digest,
  capability: binding.expected_capability_id,
  authorization_id: `test-auth-${binding.expected_task_id}`,
  provenance_sequence: 1,
  identity_id: binding.task_envelope.actor,
  scopes: binding.task_envelope.constraints.scope,
  expires_at_utc: "2099-01-01T00:00:00Z",
})

function request(method, pathname, payload, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, () => {
      const { port } = server.address();
      const body = payload === undefined || payload === null ? null : JSON.stringify(payload);
      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: pathname,
          method,
          headers: {
            ...(body ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) } : {}),
            ...extraHeaders,
          },
        },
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

describe("backend API", () => {
  after(() => {
    for (const file of [statePath, scarPath, ulpaPath]) {
      if (fs.existsSync(file)) fs.unlinkSync(file)
    }
    delete process.env.DEVASSIST_SCAR_PATH
    delete process.env.DEVASSIST_ULPA_PATH
  })

  test("serves health checks on versioned and legacy routes", async () => {
    const response = await request("GET", "/api/v1/health")

    assert.equal(response.statusCode, 200)
    assertMatch(response.body, {
      status: "healthy",
      version: "4.2.0",
    })
  })

  test("fails closed when no local inference provider is configured", async () => {
    const response = await request("POST", "/api/v1/chat", gateOnePayload({
      message: "hello",
      deviceId: "550e8400-e29b-41d4-a716-446655440000",
      timestamp: Date.now(),
    }))

    assert.equal(response.statusCode, 503)
    assertMatch(response.body, {
      error: "Inference unavailable",
      code: "INFERENCE_PROVIDER_NOT_CONFIGURED",
      authorization: { decision: "GATEONE_AUTHORIZED" },
      network_accessed: false,
    });
  });

  test("keeps chat overrides request-scoped when an unbound runtime mode is rejected", async () => {
    const response = await request("POST", "/api/v1/chat", gateOnePayload({
      messages: [{ role: "user", content: "hello" }],
      max_tokens: 256,
      runtimeMode: "hybrid",
      stream: false,
      context: {},
    }))

    assert.equal(response.statusCode, 503)
    assert.equal(response.body.code, "RUNTIME_MODE_NOT_BOUND")

    const report = await request("GET", "/api/v1/security/report")
    assert.equal(report.statusCode, 200)
    assertMatch(report.body, {
      runtimeMode: "offline",
      maxTokens: 2048,
    })
  })

  test("rejects invalid chat payloads", async () => {
    const response = await request("POST", "/api/v1/chat", gateOnePayload({ message: "" }))

    assert.equal(response.statusCode, 400)
    assert.equal(response.body.error, "Validation failed")
  })

  test("returns the live security report", async () => {
    const response = await request("GET", "/api/v1/security/report")

    assert.equal(response.statusCode, 200)
    assertMatch(response.body, {
      localFirst: true,
      runtimeMode: "offline",
      maxTokens: 2048,
    })
    assert.equal(response.body.signature.algorithm, "ML-DSA-87")
  })

  test("protects memory deletion with a signature gate", async () => {
    const createResponse = await request("POST", "/api/v1/memory", gateOnePayload({
      content: "owner note",
      kind: "text",
      author: "owner",
    }, { capability: "memory.write", capabilityId: "cap-memory-write", target: "devassist420://memory", intent: "memory.create", scope: "memory:write" }))

    assert.equal(createResponse.statusCode, 201)
    const { id } = createResponse.body.memory
    const deleteTask = createResponse.body.memory.delete_task
    const deleteTarget = `devassist420://memory/${id}`
    const deleteInput = {
      action: deleteTask.action || "memory.delete",
      resource_id: deleteTask.resource_id || id,
      resource_hash: deleteTask.resource_hash || createResponse.body.memory.payload_hash,
    }
    const deletePayload = {
      ...deleteInput,
      task_id: deleteTask.task_id,
      task_digest: deleteTask.task_digest,
      capability_id: deleteTask.capability_id,
      capability: deleteTask.capability,
      target: deleteTarget,
      intent: "memory.delete",
      scope: deleteTask.scope,
      task_envelope: {
        schema_version: "sovereignty.genesis.task-envelope.v3",
        hash_algorithm: "BLAKE3-512",
        signature_algorithm: "ML-DSA-87",
        envelope_id: deleteTask.task_id,
        digest: deleteTask.task_digest,
        actor: "owner-test",
        intent: "memory.delete",
        target: deleteTarget,
        constraints: { scope: [deleteTask.scope] },
      },
      task_payload: {
        operation: "memory.delete",
        target: deleteTarget,
        capability_id: deleteTask.capability_id,
        capability: deleteTask.capability,
        scope: deleteTask.scope,
        input: deleteInput,
      },
      gateone_receipt: { receipt_id: "test-delete-receipt" },
    }

    const denied = await request("DELETE", `/api/v1/memory/${id}`, deletePayload)
    assert.equal(denied.statusCode, 403)
    assert.match(denied.body.error, /confirmation/i)

    const signed = await request(
      "DELETE",
      `/api/v1/memory/${id}`,
      deletePayload,
      {
        "X-DevAssist-Confirm-Delete": "true",
      },
    )

    assert.equal(signed.statusCode, 204)
  })
})
