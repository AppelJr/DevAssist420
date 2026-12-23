"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { AuditRuntime, verifyChain } = require("./audit-runtime");

test("every HTTP turn gets durable SCAR start and completion records", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const req = { headers: { "x-sovereignty-session": "session-ref-000000000001" }, path: "/api/chat", method: "POST" };
  const context = runtime.beginTurn(req);
  const result = runtime.completeTurn(context, req, { statusCode: 200 });
  assert.equal(Boolean(context.scar_start), true);
  assert.equal(Boolean(result.entry_hash), true);
  assert.equal(verifyChain(runtime.scarPath).valid, true);
  const entries = runtime.scarEntries();
  assert.deepEqual(entries.map((entry) => entry.event_type), ["TURN_STARTED", "TURN_COMPLETED"]);
  assert.equal(entries[0].session_ref, entries[1].session_ref);
  assert.equal(entries[0].turn_ref, entries[1].turn_ref);
  assert.equal(entries[0].turn_sequence, 1);
  const report = runtime.report();
  assert.equal(report.turn_count, 1);
  assert.equal(report.turn_reports[0].session_ref, context.session_ref);
  assert.equal(report.turn_reports[0].status, "NOT_APPLICABLE");
  assert.equal(report.turn_reports[0].cost_usd, null);
});

test("session cookie preserves a stable session enum across HTTP turns", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const headers = {};
  const response = {
    getHeader(name) { return headers[name]; },
    setHeader(name, value) { headers[name] = value; },
  };
  const first = runtime.beginTurn({ headers: {}, path: "/api/chat", method: "POST" }, response);
  const cookieHeader = headers["Set-Cookie"].find((value) => value.startsWith("sovereignty_session="));
  assert.equal(Boolean(cookieHeader), true);
  assert.equal(cookieHeader.includes("HttpOnly"), true);
  assert.equal(cookieHeader.includes("SameSite=Strict"), true);
  const second = runtime.beginTurn({
    headers: { cookie: `sovereignty_session=${first.session_ref}` },
    path: "/api/chat",
    method: "POST",
  }, response);
  assert.equal(second.session_ref, first.session_ref);
  assert.equal(second.turn_sequence, 2);
});

test("provider invocation produces one correlated ULPA event and SCAR reference", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const req = { headers: { "x-sovereignty-session": "session-ref-000000000002" }, path: "/api/chat", method: "POST" };
  const context = runtime.beginTurn(req);
  const invocationRef = "invocation-ref-0000000000001";
  runtime.beginInvocation(context, { invocationRef, provider: "local-inference-adapter", model: "local-text" });
  const recorded = runtime.recordInvocation({
    context, invocationRef, provider: "local-inference-adapter", model: "local-text", status: "PASS",
  });
  assert.equal(recorded.ulpa.event_type, "PROVIDER_INVOCATION");
  assert.equal(recorded.ulpa.session_ref, context.session_ref);
  assert.equal(recorded.ulpa.turn_ref, context.turn_ref);
  assert.equal(recorded.ulpa.turn_sequence, context.turn_sequence);
  assert.equal(recorded.ulpa.evidence_status, "UNVERIFIABLE");
  assert.equal(recorded.ulpa.billing_status, "UNVERIFIABLE");
  assert.equal(recorded.ulpa.currency, "USD");
  assert.equal(recorded.ulpa.cost_microunits, null);
  assert.equal(runtime.ulpaEntries().length, 1);
  assert.equal(verifyChain(runtime.ulpaPath, "sha256").valid, true);
  assert.equal(runtime.scarEntries().some((entry) => entry.event_type === "ULPA_INVOCATION_RECORDED"), true);
  runtime.completeTurn(context, req, { statusCode: 200 });
  const turn = runtime.report().turn_reports.find((item) => item.turn_ref === context.turn_ref);
  assert.equal(turn.status, "UNVERIFIABLE");
  assert.equal(turn.invocation_count, 1);
  assert.equal(turn.billing_status, "UNVERIFIABLE");
  assert.equal(turn.cost_usd, null);
});

test("USD report never converts unknown billing to zero", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const req = { headers: {}, path: "/api/chat", method: "POST" };
  const context = runtime.beginTurn(req);
  runtime.recordInvocation({ context, provider: "local-inference-adapter", model: "local-text", status: "PASS" });
  runtime.completeTurn(context, req, { statusCode: 200 });
  const report = runtime.report();
  assert.equal(report.reporting_currency, "USD");
  assert.equal(report.total_cost_status, "INCOMPLETE");
  assert.equal(report.verified_cost_usd, null);
  assert.equal(report.known_verified_subtotal_usd, null);
  assert.equal(report.turn_reports[0].status, "UNVERIFIABLE");
  assert.equal(report.turn_reports[0].cost_usd, null);
  assert.equal(report.unverified_or_pending_count, 1);
});

test("turn sequence continues after runtime restart", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const scarPath = path.join(dir, "scar.jsonl");
  const ulpaPath = path.join(dir, "ulpa.jsonl");
  const first = new AuditRuntime({ scarPath, ulpaPath });
  const req = { headers: { "x-sovereignty-session": "session-ref-000000000003" }, path: "/api/chat", method: "POST" };
  assert.equal(first.beginTurn(req).turn_sequence, 1);
  const second = new AuditRuntime({ scarPath, ulpaPath });
  assert.equal(second.beginTurn(req).turn_sequence, 2);
});

test("empty ledger is not reported as verified zero-cost usage", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const report = runtime.report();
  assert.equal(report.invocation_count, 0);
  assert.equal(report.total_cost_status, "NOT_APPLICABLE");
  assert.equal(report.verified_cost_usd, null);
});

test("interrupted provider invocation remains pending, not missing or zero-cost", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const runtime = new AuditRuntime({
    scarPath: path.join(dir, "scar.jsonl"),
    ulpaPath: path.join(dir, "ulpa.jsonl"),
  });
  const req = { headers: {}, path: "/api/chat", method: "POST" };
  const context = runtime.beginTurn(req);
  runtime.beginInvocation(context, {
    invocationRef: "invocation-ref-pending-00001",
    provider: "local-inference-adapter",
    model: "local-text",
  });
  const report = runtime.report();
  assert.equal(report.invocation_count, 1);
  assert.equal(report.completed_invocation_count, 0);
  assert.equal(report.pending_invocation_count, 1);
  assert.equal(report.total_cost_status, "INCOMPLETE");
  assert.equal(report.verified_cost_usd, null);
});

test("stale append lock is recovered safely", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const scarPath = path.join(dir, "scar.jsonl");
  const runtime = new AuditRuntime({ scarPath, ulpaPath: path.join(dir, "ulpa.jsonl") });
  const lockPath = scarPath + ".lock";
  fs.mkdirSync(lockPath);
  fs.writeFileSync(path.join(lockPath, "owner.json"), JSON.stringify({
    pid: 2147483647,
    token: "stale-lock",
    acquired_at_ms: Date.now(),
  }));
  const req = { headers: {}, path: "/api/chat", method: "POST" };
  const context = runtime.beginTurn(req);
  assert.equal(Boolean(context.scar_start), true);
  assert.equal(verifyChain(scarPath).valid, true);
});

test("tampered SCAR entry is detected", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "devassist-audit-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const scarPath = path.join(dir, "scar.jsonl");
  const runtime = new AuditRuntime({ scarPath, ulpaPath: path.join(dir, "ulpa.jsonl") });
  const req = { headers: {}, path: "/api/chat", method: "POST" };
  runtime.beginTurn(req);
  const lines = fs.readFileSync(scarPath, "utf8").trim().split("\n");
  const entry = JSON.parse(lines[0]);
  entry.result = "TAMPERED";
  lines[0] = JSON.stringify(entry);
  fs.writeFileSync(scarPath, lines.join("\n") + "\n");
  assert.equal(verifyChain(scarPath).valid, false);
});
