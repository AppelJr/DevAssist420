#!/usr/bin/env node

const app = require("./index")

const HOST = process.env.HOST || "127.0.0.1"
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"])
const containerBindAllowed = process.env.ALLOW_CONTAINER_BIND === "true"
if (!LOOPBACK_HOSTS.has(HOST) && !(HOST === "0.0.0.0" && containerBindAllowed)) {
  throw new Error("DevAssist420 API may bind to 0.0.0.0 only inside an explicitly enabled container")
}

const PORT = Number(process.env.PORT || process.env.BRIDGE_PORT) || 9897
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error("DevAssist420 API PORT must be an integer between 1 and 65535")
}

const server = app.listen(PORT, HOST, () => {
  const address = server.address()
  const actualPort = typeof address === "object" && address ? address.port : PORT
  console.log(`DevAssist420 API server running on ${HOST}:${actualPort}`)
})
