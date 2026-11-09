"use strict";

const { requireParallelGateAuthorization } = require("./parallel-gate-middleware");

function response() {
  return {
    statusCode: 200,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; }
  };
}

test("missing authorization is denied", () => {
  const req = { body: { taskId: "task-1" } };
  const res = response();
  let continued = false;
  requireParallelGateAuthorization(req, res, () => { continued = true; });
  expect(res.statusCode).toBe(403);
  expect(res.body.code).toBe("GATE_AUTHORIZATION_REQUIRED");
  expect(continued).toBe(false);
});

test("task-mismatched authorization is denied", () => {
  const req = {
    body: { taskId: "task-1" },
    sovereigntyAuthorization: { isValidFor: () => false }
  };
  const res = response();
  requireParallelGateAuthorization(req, res, () => {});
  expect(res.statusCode).toBe(403);
});

test("verified task-bound authorization proceeds", () => {
  const req = {
    body: { taskId: "task-1" },
    sovereigntyAuthorization: { isValidFor: (id) => id === "task-1" }
  };
  const res = response();
  let continued = false;
  requireParallelGateAuthorization(req, res, () => { continued = true; });
  expect(continued).toBe(true);
  expect(req.parallelTaskId).toBe("task-1");
});
