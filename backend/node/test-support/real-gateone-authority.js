"use strict";

const { PQCProvider } = require("../pqc-provider");
const { canonicalJson } = require("../state-store");

class RealGateOneTestAuthority {
  constructor() {
    this.pqc = new PQCProvider();
    this.keyPair = this.pqc.generateKeyPair();
    this.publicKeyB64 = this.keyPair.publicKey.toString("base64");
  }

  issueTask(options = {}) {
    const taskId = options.taskId || `task-${cryptoRandomId()}`;
    const identityId = options.identityId || "owner:test-device";
    const capabilityId = options.capabilityId || "cap-inference";
    const capability = options.capability || "ai.inference";
    const target = options.target || "service://devassist420/local-inference";
    const intent = options.intent || "ai.inference";
    const scope = options.scope || "ai.inference";
    const scopes = [...new Set(options.scopes || [scope])].sort();
    const input = options.input || {};
    const now = options.now instanceof Date ? options.now : new Date();
    const issuedAt = options.issuedAt || now.toISOString();
    const expiresAt = options.expiresAt || new Date(now.getTime() + 120_000).toISOString();

    const taskPayload = {
      operation: intent,
      target,
      capability_id: capabilityId,
      capability,
      scope,
      input,
    };
    const payloadDigest = this.pqc.hash(Buffer.from(canonicalJson(taskPayload), "utf8"));
    const envelopeUnsigned = {
      schema_version: "sovereignty.genesis.task-envelope.v3",
      hash_algorithm: "BLAKE3-512",
      signature_algorithm: "ML-DSA-87",
      envelope_id: taskId,
      ts: now.toISOString(),
      actor: identityId,
      intent,
      target,
      constraints: {
        scope: scopes,
        payload_digest: payloadDigest,
      },
      parent_hash: this.pqc.hash(Buffer.from("owner-approved-test-parent", "utf8")),
      approval_id: options.approvalId || "owner-approval-test",
    };
    const taskDigest = this.pqc.hash(Buffer.from(canonicalJson(envelopeUnsigned), "utf8"));
    const envelopeSignature = this.pqc.sign(Buffer.from(taskDigest, "hex"), this.keyPair.secretKey);
    const taskEnvelope = {
      ...envelopeUnsigned,
      signature_b64: envelopeSignature.toString("base64"),
      digest: taskDigest,
    };

    const receiptUnsigned = {
      schema_version: "sovereignty.gate.authorization.v2",
      hash_algorithm: "BLAKE3-512",
      signature_algorithm: "ML-DSA-87",
      issuer: "gateone",
      audiences: ["devassist420"],
      task_id: taskId,
      task_digest: taskDigest,
      authorization_id: options.authorizationId || `gate-auth-${taskId}`,
      allowed: true,
      identity_id: identityId,
      capability_id: capabilityId,
      scopes,
      policy_hash: this.pqc.hash(Buffer.from("owner-approved-test-policy", "utf8")),
      provenance_sequence: options.provenanceSequence ?? 1,
      issued_at: issuedAt,
      expires_at: expiresAt,
    };
    const receiptDigest = this.pqc.hash(Buffer.from(canonicalJson(receiptUnsigned), "utf8"));
    const receiptSignature = this.pqc.sign(Buffer.from(receiptDigest, "hex"), this.keyPair.secretKey);
    const gateoneReceipt = {
      ...receiptUnsigned,
      digest: receiptDigest,
      signature_b64: receiptSignature.toString("base64"),
    };

    const body = {
      ...input,
      task_id: taskId,
      task_digest: taskDigest,
      capability_id: capabilityId,
      capability,
      target,
      intent,
      scope,
      task_envelope: taskEnvelope,
      task_payload: taskPayload,
      gateone_receipt: gateoneReceipt,
    };
    return { body, taskEnvelope, taskPayload, gateoneReceipt, taskDigest };
  }

  verifyReceipt(receipt, binding) {
    const scope = binding?.task_envelope?.constraints?.scope?.[0];
    return this.pqc.verifyGateOneReceipt(
      receipt,
      {
        task_id: binding.expected_task_id,
        task_digest: binding.expected_task_digest,
        capability: binding.expected_capability_id,
        scope,
      },
      this.publicKeyB64
    );
  }
}

function cryptoRandomId() {
  return require("node:crypto").randomUUID();
}

module.exports = { RealGateOneTestAuthority };
