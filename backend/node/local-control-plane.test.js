const http = require("node:http")
const assert = require("node:assert/strict")
const { after, afterEach, before, describe, test } = require("node:test")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")

let app
let apiServer
let inferenceServer
let inferenceCalls = 0

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject)
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject)
      resolve(server.address())
    })
  })
}

function post(body) {
  return new Promise((resolve, reject) => {
    apiServer = app.listen(0, "127.0.0.1", () => {
      const encoded = JSON.stringify(body)
      const req = http.request({
        host: "127.0.0.1",
        port: apiServer.address().port,
        path: "/api/v1/shortcut/route",
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(encoded) },
      }, (res) => {
        let data = ""
        res.setEncoding("utf8")
        res.on("data", (chunk) => { data += chunk })
        res.on("end", () => apiServer.close(() => {
          apiServer = null
          resolve({ statusCode: res.statusCode, body: JSON.parse(data) })
        }))
      })
      req.on("error", (error) => apiServer.close(() => reject(error)))
      req.end(encoded)
    })
  })
}

function gateOneBody(overrides = {}) {
  const taskId = "task-shortcut-1"
  const taskDigest = "a".repeat(128)
  const target = "devassist420://shortcut"
  const intent = "speak_response"
  const scope = "shortcut:speak_response"
  const envelope = {
    schema_version: "sovereignty.genesis.task-envelope.v3",
    hash_algorithm: "BLAKE3-512",
    signature_algorithm: "ML-DSA-87",
    envelope_id: taskId,
    digest: taskDigest,
    actor: "owner-1",
    intent,
    target,
    constraints: { scope: [scope] },
  }
  const base = { text: "speak this", ...overrides }
  const capability = base.capability || "speak_response"
  const capabilityId = base.capability_id || "cap-speak-response"
  const input = { ...base }
  delete input.capability
  delete input.capability_id
  delete input.target
  delete input.intent
  delete input.scope
  return {
    ...input,
    task_id: taskId,
    task_digest: taskDigest,
    capability_id: capabilityId,
    capability,
    target,
    intent,
    scope,
    task_envelope: envelope,
    task_payload: { operation: intent, target, capability_id: capabilityId, capability, scope, input },
    gateone_receipt: Object.prototype.hasOwnProperty.call(overrides, "gateone_receipt")
      ? overrides.gateone_receipt
      : { receipt_id: "opaque-test-receipt" },
  }
}

describe("GateOne-protected Shortcut route", () => {
  const statePath = path.join(os.tmpdir(), `devassist-shortcut-test-${process.pid}.json`)

  before(async () => {
    inferenceServer = http.createServer((_req, res) => {
      inferenceCalls += 1
      const body = JSON.stringify({ choices: [{ message: { content: "actual loopback inference response" } }] })
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) })
      res.end(body)
    })
    const address = await listen(inferenceServer)
    process.env.DEVASSIST_INFERENCE_URL = `http://127.0.0.1:${address.port}/v1/chat`
    process.env.DEVASSIST_STATE_PATH = statePath
    process.env.DEVASSIST_SCAR_PATH = path.join(os.tmpdir(), `devassist-shortcut-scar-${process.pid}.jsonl`)
    process.env.DEVASSIST_ULPA_PATH = path.join(os.tmpdir(), `devassist-shortcut-ulpa-${process.pid}.jsonl`)
    process.env.DEVASSIST_PQC_KEY_DIR = path.join(os.tmpdir(), `devassist-shortcut-keys-${process.pid}`)
    process.env.DEVASSIST_EVIDENCE_PATH = path.join(os.tmpdir(), `devassist-shortcut-evidence-${process.pid}.jsonl`)
    app = require("./index")
    app.locals.verifyGateOneReceipt = async (_receipt, binding) => ({
      signature_verified: true,
      hash_algorithm: "BLAKE3-512",
      signature_algorithm: "ML-DSA-87",
      issuer: "gateone",
      decision: "ALLOW",
      task_id: binding.expected_task_id,
      task_digest: binding.expected_task_digest,
      capability: binding.expected_capability_id,
      authorization_id: "gate-auth-shortcut-1",
  provenance_sequence: 1,
      identity_id: binding.task_envelope.actor,
      scopes: binding.task_envelope.constraints.scope,
      expires_at_utc: "2099-01-01T00:00:00Z",
    })
  })

  afterEach(async () => {
    if (apiServer) await new Promise((resolve) => apiServer.close(resolve))
    apiServer = null
  })

  after(async () => {
    if (inferenceServer) await new Promise((resolve) => inferenceServer.close(resolve))
    if (fs.existsSync(statePath)) fs.unlinkSync(statePath)
    fs.rmSync(process.env.DEVASSIST_PQC_KEY_DIR, { recursive: true, force: true })
    if (fs.existsSync(process.env.DEVASSIST_EVIDENCE_PATH)) fs.unlinkSync(process.env.DEVASSIST_EVIDENCE_PATH)
    for (const file of [process.env.DEVASSIST_SCAR_PATH, process.env.DEVASSIST_ULPA_PATH]) {
      if (file && fs.existsSync(file)) fs.unlinkSync(file)
    }
    delete process.env.DEVASSIST_SCAR_PATH
    delete process.env.DEVASSIST_ULPA_PATH
    delete process.env.DEVASSIST_INFERENCE_URL
    delete process.env.DEVASSIST_STATE_PATH
    delete process.env.DEVASSIST_PQC_KEY_DIR
    delete process.env.DEVASSIST_EVIDENCE_PATH
  })

  test("caller-supplied owner label cannot replace a GateOne receipt", async () => {
    const before = inferenceCalls
    const result = await post(gateOneBody({ actor_type: "owner", gateone_receipt: undefined }))
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "GATE_AUTHORIZATION_REQUIRED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("caller-supplied confirmation cannot replace GateOne authorization", async () => {
    const before = inferenceCalls
    const result = await post(gateOneBody({ confirmation: true, gateone_receipt: undefined }))
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "GATE_AUTHORIZATION_REQUIRED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("body-supplied owner override cannot bypass GateOne authorization", async () => {
    const before = inferenceCalls
    const result = await post(gateOneBody({
      capability: "execute_local_command",
      capability_id: "cap-execute",
      confirmation: true,
      override: true,
      gateone_receipt: undefined,
    }))
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "GATE_AUTHORIZATION_REQUIRED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("model actor label cannot replace the owner-bound GateOne receipt", async () => {
    const before = inferenceCalls
    const result = await post(gateOneBody({ actor_type: "model", gateone_receipt: undefined }))
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "GATE_AUTHORIZATION_REQUIRED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("verified GateOne receipt is recorded before the configured local capability executes", async () => {
    const before = inferenceCalls
    const result = await post(gateOneBody({ confirmation: true }))
    assert.equal(result.statusCode, 200)
    assert.equal(result.body.status, "completed")
    assert.equal(result.body.authorization.decision, "GATEONE_RECEIPT_VERIFIED")
    assert.equal(result.body.authorization.authorization_id, "gate-auth-shortcut-1")
    assert.equal(typeof result.body.audit.authorization_event_hash, "string")
    assert.equal(result.body.audit.authorization_event_hash.length > 0, true)
    assert.equal(result.body.network_accessed, true)
    assert.equal(inferenceCalls, before + 1)
  })
})
