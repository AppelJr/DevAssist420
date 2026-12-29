const fs = require("node:fs")
const http = require("node:http")
const os = require("node:os")
const path = require("node:path")

const { after, describe, test } = require("node:test")
const assert = require("node:assert/strict")
const { RealGateOneTestAuthority } = require("../test-support/real-gateone-authority")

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
const gateOneAuthority = new RealGateOneTestAuthority();

function gateOnePayload(base = {}, options = {}) {
  return gateOneAuthority.issueTask({
    input: base,
    taskId: options.taskId,
    identityId: options.identityId || "owner-test",
    capability: options.capability || "ai.inference",
    capabilityId: options.capabilityId || `cap-${options.capability || "ai.inference"}`,
    target: options.target || "devassist420://chat",
    intent: options.intent || "ai.inference",
    scope: options.scope || "ai.inference",
    scopes: options.scopes,
    issuedAt: options.issuedAt,
    expiresAt: options.expiresAt,
  }).body;
}

app.locals.verifyGateOneReceipt = gateOneAuthority.verifyReceipt.bind(gateOneAuthority);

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

  test("fails closed when no pipeline slot is configured", async () => {
    const response = await request("POST", "/api/v1/chat", gateOnePayload({
      message: "hello",
      pipeline_id: "pipeline-001",
      deviceId: "550e8400-e29b-41d4-a716-446655440000",
      timestamp: Date.now(),
    }))

    assert.equal(response.statusCode, 403)
    assertMatch(response.body, {
      error: "Inference unavailable",
      code: "PIPELINE_NOT_CONFIGURED",
      authorization: {
        decision: "ALLOW",
        signature_verified: true,
        hash_algorithm: "BLAKE3-512",
        signature_algorithm: "ML-DSA-87",
      },
      network_accessed: false,
    });
  });

  test("records an invalid GateOne receipt as a SCAR denial without execution", async () => {
    const payload = gateOnePayload({ message: "do not execute", pipeline_id: "pipeline-001" })
    payload.gateone_receipt = {}
    const response = await request("POST", "/api/v1/chat", payload)

    assert.equal(response.statusCode, 403)
    assert.equal(response.body.execution_performed, false)
    assert.equal(response.body.network_accessed, false)
    const events = fs.readFileSync(scarPath, "utf8").trim().split("\\n").filter(Boolean).map((line) => JSON.parse(line))
    const denial = events.find((event) => event.event_type === "GATEONE_AUTHORIZATION_DENIED")
    assert.ok(denial)
    assert.equal(denial.result, "DENIED")
    assert.equal(denial.execution_performed, false)
    assert.equal(denial.network_accessed, false)
    assert.equal(denial.claimed_pipeline_id, "pipeline-001")
  })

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
    const deletePayload = gateOneAuthority.issueTask({
      taskId: deleteTask.task_id,
      identityId: createResponse.body.memory.author,
      capabilityId: deleteTask.capability_id,
      capability: deleteTask.capability,
      target: deleteTask.target,
      intent: deleteTask.intent,
      scope: deleteTask.scope,
      input: deleteTask.task_payload.input,
    }).body

    const denied = await request("DELETE", `/api/v1/memory/${id}`, deletePayload)
    assert.equal(denied.statusCode, 403)
    assert.match(denied.body.error, /confirmation/i)

    const freshDeletePayload = gateOneAuthority.issueTask({
      taskId: deleteTask.task_id,
      identityId: createResponse.body.memory.author,
      capabilityId: deleteTask.capability_id,
      capability: deleteTask.capability,
      target: deleteTask.target,
      intent: deleteTask.intent,
      scope: deleteTask.scope,
      input: deleteTask.task_payload.input,
    }).body
    const signed = await request(
      "DELETE",
      `/api/v1/memory/${id}`,
      freshDeletePayload,
      {
        "X-DevAssist-Confirm-Delete": "true",
      },
    )

    assert.equal(signed.statusCode, 204)
  })
})
