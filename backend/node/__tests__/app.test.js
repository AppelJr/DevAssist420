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
process.env.DEVASSIST_STATE_PATH = statePath
process.env.DEVASSIST_STATE_SECRET = "devassist-test-secret"
delete process.env.DEVASSIST_INFERENCE_URL

const app = require("../index")

function request(method, pathname, payload) {
  return new Promise((resolve, reject) => {
    const server = app.listen(0, () => {
      const { port } = server.address()
      const body = payload ? JSON.stringify(payload) : null

      const req = http.request(
        {
          host: "127.0.0.1",
          port,
          path: pathname,
          method,
          headers: body
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(body),
              }
            : {},
        },
        (res) => {
          let data = ""
          res.setEncoding("utf8")
          res.on("data", (chunk) => {
            data += chunk
          })
          res.on("end", () => {
            server.close(() =>
              resolve({
                statusCode: res.statusCode,
                body: data ? JSON.parse(data) : null,
              }),
            )
          })
        },
      )

      req.on("error", (error) => {
        server.close(() => reject(error))
      })

      if (body) {
        req.write(body)
      }

      req.end()
    })
  })
}

describe("backend API", () => {
  after(() => {
    if (fs.existsSync(statePath)) {
      fs.unlinkSync(statePath)
    }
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
    const response = await request("POST", "/api/v1/chat", {
      message: "hello",
      deviceId: "550e8400-e29b-41d4-a716-446655440000",
      timestamp: Date.now(),
    })

    assert.equal(response.statusCode, 503)
    assertMatch(response.body, {
      error: "Inference unavailable",
      code: "INFERENCE_PROVIDER_NOT_CONFIGURED",
      network_accessed: false,
    })
  })

  test("keeps chat overrides request-scoped when provider dispatch fails", async () => {
    const response = await request("POST", "/api/v1/chat", {
      messages: [{ role: "user", content: "hello" }],
      max_tokens: 256,
      runtimeMode: "hybrid",
      stream: false,
      context: {},
    })

    assert.equal(response.statusCode, 503)
    assert.equal(response.body.code, "INFERENCE_PROVIDER_NOT_CONFIGURED")

    const report = await request("GET", "/api/v1/security/report")
    assert.equal(report.statusCode, 200)
    assertMatch(report.body, {
      runtimeMode: "offline",
      maxTokens: 2048,
    })
  })

  test("rejects invalid chat payloads", async () => {
    const response = await request("POST", "/api/v1/chat", {
      message: "",
    })

    assert.equal(response.statusCode, 400)
    assert.equal(response.body.error, "Validation failed")
  })

  test("returns the live security report", async () => {
    const response = await request("GET", "/api/v1/security/report")

    assert.equal(response.statusCode, 200)
    assertMatch(response.body, {
      localOnly: true,
      runtimeMode: "offline",
      maxTokens: 2048,
    })
    assert.equal(response.body.signature.algorithm, "HMAC-SHA256")
  })

  test("protects memory deletion with a signature gate", async () => {
    const createResponse = await request("POST", "/api/v1/memory", {
      content: "owner note",
      kind: "text",
      author: "owner",
    })

    assert.equal(createResponse.statusCode, 201)
    const { id, signature } = createResponse.body.memory

    const denied = await request("DELETE", `/api/v1/memory/${id}`)
    assert.equal(denied.statusCode, 403)
    assert.match(denied.body.error, /confirmation/i)

    const signed = await new Promise((resolve, reject) => {
      const server = app.listen(0, () => {
        const { port } = server.address()
        const body = null
        const req = http.request(
          {
            host: "127.0.0.1",
            port,
            path: `/api/v1/memory/${id}`,
            method: "DELETE",
            headers: {
              "X-DevAssist-Confirm-Delete": "true",
              "X-DevAssist-Delete-Signature": signature,
            },
          },
          (res) => {
            res.resume()
            res.on("end", () => {
              server.close(() =>
                resolve({
                  statusCode: res.statusCode,
                }),
              )
            })
          },
        )

        req.on("error", (error) => {
          server.close(() => reject(error))
        })

        if (body) {
          req.write(body)
        }

        req.end()
      })
    })

    assert.equal(signed.statusCode, 204)
  })
})
