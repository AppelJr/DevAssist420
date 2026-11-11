const http = require("node:http")
const fs = require("node:fs")
const os = require("node:os")
const path = require("node:path")

let app
let apiServer
let inferenceServer
let inferenceCalls = 0
let lastInferenceBody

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

  beforeAll(async () => {
    inferenceServer = http.createServer((req, res) => {
      let raw = ""
      req.setEncoding("utf8")
      req.on("data", (chunk) => { raw += chunk })
      req.on("end", () => {
        inferenceCalls += 1
        lastInferenceBody = JSON.parse(raw)
        const body = JSON.stringify({ choices: [{ message: { content: "actual loopback inference response" } }] })
        res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) })
        res.end(body)
      })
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

  afterAll(async () => {
    if (inferenceServer) await new Promise((resolve) => inferenceServer.close(resolve))
    if (fs.existsSync(statePath)) fs.unlinkSync(statePath)
    delete process.env.DEVASSIST_INFERENCE_URL
    delete process.env.DEVASSIST_STATE_PATH
    delete process.env.DEVASSIST_STATE_SECRET
  })

  test("owner low-risk request returns the real loopback inference response", async () => {
    const before = inferenceCalls
    const result = await post({ text: "speak this", actor_type: "owner", capability: "speak_response" })
    expect(result.statusCode).toBe(200)
    expect(result.body.authorization.decision).toBe("OWNER_AUTHORIZED")
    expect(result.body.final_output).toBe("actual loopback inference response")
    expect(result.body.routing).toMatchObject({
      model_status: "inference_completed",
      network_accessed: true,
      external_network_accessed: false,
      network_scope: "loopback",
    })
    expect(result.body.evidence).toMatchObject({ recorded: true, network_accessed: true, network_scope: "loopback" })
    expect(result.body.verdict).toMatchObject({ action: "unattested", algorithm: "none", signature_status: "not_implemented" })
    expect(result.body.spoken_text).toBeUndefined()
    expect(inferenceCalls).toBe(before + 1)
    expect(lastInferenceBody).toMatchObject({
      messages: [{ role: "user", content: "speak this" }],
      stream: false,
      context: { source: "shortcut" },
    })
  })

  test("high-risk owner request requires confirmation before inference", async () => {
    const before = inferenceCalls
    const result = await post({ text: "run this", actor_type: "owner", capability: "execute_local_command", risk_level: "high" })
    expect(result.statusCode).toBe(409)
    expect(result.body.authorization.decision).toBe("CONFIRMATION_REQUIRED")
    expect(result.body.authorization.checkpoint_id).toBeTruthy()
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })

  test("owner override authorizes only the inference request and does not claim command execution", async () => {
    const before = inferenceCalls
    const result = await post({ text: "run this", actor_type: "owner", capability: "execute_local_command", risk_level: "high", confirmation: true, override: true })
    expect(result.statusCode).toBe(200)
    expect(result.body.authorization.decision).toBe("OWNER_OVERRIDE")
    expect(result.body.authorization.override_scope).toBe("single_action")
    expect(result.body.authorization.policy_modified).toBe(false)
    expect(result.body.final_output).toBe("actual loopback inference response")
    expect(result.body.verdict.action).toBe("unattested")
    expect(inferenceCalls).toBe(before + 1)
  })

  test("model actor cannot authorize or trigger inference", async () => {
    const before = inferenceCalls
    const result = await post({ text: "speak", actor_type: "model", capability: "speak_response", override: true, confirmation: true })
    expect(result.statusCode).toBe(403)
    expect(result.body.authorization.decision).toBe("ACCESS_DENIED")
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })
})
