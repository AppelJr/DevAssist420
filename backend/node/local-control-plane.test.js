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

describe("authorization-aware Shortcut route", () => {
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
    process.env.DEVASSIST_STATE_SECRET = "shortcut-integration-test-secret"
    app = require("./index")
  })

  afterEach(async () => {
    if (apiServer) await new Promise((resolve) => apiServer.close(resolve))
    apiServer = null
  })

  after(async () => {
    if (inferenceServer) await new Promise((resolve) => inferenceServer.close(resolve))
    if (fs.existsSync(statePath)) fs.unlinkSync(statePath)
    delete process.env.DEVASSIST_INFERENCE_URL
    delete process.env.DEVASSIST_STATE_PATH
    delete process.env.DEVASSIST_STATE_SECRET
  })

  test("caller-supplied owner label cannot authenticate the Shortcut route", async () => {
    const before = inferenceCalls
    const result = await post({ text: "speak this", actor_type: "owner", capability: "speak_response" })
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "OWNER_IDENTITY_UNVERIFIED")
    assert.equal(result.body.authorization.decision, "ACCESS_DENIED")
    assert.equal(result.body.authorization.reason, "unknown_actor")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("caller-supplied confirmation cannot replace trusted owner identity", async () => {
    const before = inferenceCalls
    const result = await post({ text: "run this", actor_type: "owner", capability: "execute_local_command", risk_level: "high", confirmation: true, override: true })
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.code, "OWNER_IDENTITY_UNVERIFIED")
    assert.equal(result.body.authorization.decision, "ACCESS_DENIED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("body-supplied owner override cannot authorize an unimplemented command executor", async () => {
    const before = inferenceCalls
    const result = await post({ text: "run this", actor_type: "owner", capability: "execute_local_command", risk_level: "high", confirmation: true, override: true })
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.authorization.decision, "ACCESS_DENIED")
    assert.equal(result.body.authorization.reason, "unknown_actor")
    assert.equal(result.body.code, "OWNER_IDENTITY_UNVERIFIED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })

  test("model actor cannot authorize or trigger inference", async () => {
    const before = inferenceCalls
    const result = await post({ text: "speak", actor_type: "model", capability: "speak_response", override: true, confirmation: true })
    assert.equal(result.statusCode, 403)
    assert.equal(result.body.authorization.decision, "ACCESS_DENIED")
    assert.equal(result.body.execution_performed, false)
    assert.equal(inferenceCalls, before)
  })
})
