const http = require("node:http")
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

  beforeAll(async () => {
    inferenceServer = http.createServer((_req, res) => {
      inferenceCalls += 1
      const body = JSON.stringify({ choices: [{ message: { content: "actual loopback inference response" } }] })
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) })
      res.end(body)
    })
    const address = await listen(inferenceServer)
    process.env.DEVASSIST_INFERENCE_URL = `http://127.0.0.1:${address.port}/v1/chat`
    process.env.DEVASSIST_STATE_PATH = statePath
    process.env.DEVASSIST_PQC_KEY_DIR = path.join(os.tmpdir(), `devassist-shortcut-keys-${process.pid}`)
    process.env.DEVASSIST_EVIDENCE_PATH = path.join(os.tmpdir(), `devassist-shortcut-evidence-${process.pid}.jsonl`)
    app = require("./index")
  })

  afterEach(async () => {
    if (apiServer) await new Promise((resolve) => apiServer.close(resolve))
    apiServer = null
  })

  afterAll(async () => {
    if (inferenceServer) await new Promise((resolve) => inferenceServer.close(resolve))
    if (fs.existsSync(statePath)) fs.unlinkSync(statePath)
    fs.rmSync(process.env.DEVASSIST_PQC_KEY_DIR, { recursive: true, force: true })
    if (fs.existsSync(process.env.DEVASSIST_EVIDENCE_PATH)) fs.unlinkSync(process.env.DEVASSIST_EVIDENCE_PATH)
    delete process.env.DEVASSIST_INFERENCE_URL
    delete process.env.DEVASSIST_STATE_PATH
    delete process.env.DEVASSIST_PQC_KEY_DIR
    delete process.env.DEVASSIST_EVIDENCE_PATH
  })

  test("caller-supplied owner label cannot authenticate the Shortcut route", async () => {
    const before = inferenceCalls
    const { PQCProvider } = require("./pqc-provider")
    const { shortcutTaskBinding } = require("./local-control-plane")
    const binding = shortcutTaskBinding({ text: "speak this", modelId: "local-text", maxTokens: 2048, pqcProvider: new PQCProvider() })
    const result = await post({ text: "speak this", actor_type: "owner", ...binding })
    expect(result.statusCode).toBe(403)
    expect(result.body.code).toBe("GATE_AUTHORIZATION_REQUIRED")
    expect(result.body.authorization.decision).toBe("ACCESS_DENIED")
    expect(result.body.execution_performed).toBe(false)
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })

  test("caller-supplied confirmation cannot replace trusted owner identity", async () => {
    const before = inferenceCalls
    const { PQCProvider } = require("./pqc-provider")
    const { shortcutTaskBinding } = require("./local-control-plane")
    const binding = shortcutTaskBinding({ text: "run this", modelId: "local-text", maxTokens: 2048, pqcProvider: new PQCProvider() })
    const result = await post({ text: "run this", actor_type: "owner", risk_level: "high", confirmation: true, override: true, ...binding })
    expect(result.statusCode).toBe(403)
    expect(result.body.code).toBe("GATE_AUTHORIZATION_REQUIRED")
    expect(result.body.authorization.decision).toBe("ACCESS_DENIED")
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })

  test("body-supplied owner override cannot authorize an unimplemented command executor", async () => {
    const before = inferenceCalls
    const result = await post({ text: "run this", actor_type: "owner", capability: "execute_local_command", risk_level: "high", confirmation: true, override: true })
    expect(result.statusCode).toBe(403)
    expect(result.body.code).toBe("GATE_AUTHORIZATION_REQUIRED")
    expect(result.body.execution_performed).toBe(false)
    expect(result.body.code).toBe("GATE_AUTHORIZATION_REQUIRED")
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })

  test("model actor cannot authorize or trigger inference", async () => {
    const before = inferenceCalls
    const { PQCProvider } = require("./pqc-provider")
    const { shortcutTaskBinding } = require("./local-control-plane")
    const binding = shortcutTaskBinding({ text: "speak", modelId: "local-text", maxTokens: 2048, pqcProvider: new PQCProvider() })
    const result = await post({ text: "speak", actor_type: "model", override: true, confirmation: true, ...binding })
    expect(result.statusCode).toBe(403)
    expect(result.body.authorization.decision).toBe("ACCESS_DENIED")
    expect(result.body.execution_performed).toBe(false)
    expect(inferenceCalls).toBe(before)
  })
})
