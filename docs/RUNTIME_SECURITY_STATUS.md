# DevAssist420 Runtime Security Status

**Scope:** Node backend source at the default branch commit inspected for this update. This document is a source-level status record, not a certification.

## Verified implementation

| Control | Observed implementation | Boundary |
|---|---|---|
| API binding | Loopback by default; optional container bind requires explicit environment flag | Not remote authentication |
| Inference transport | HTTP POST to configured loopback endpoint; remote URLs rejected; redirect disabled; timeout and response-size limit | No external provider invocation |
| Input validation | Bounded chat messages, token limits, context size, and Shortcut text length | Does not authenticate the caller |
| Rate limiting | Express rate limiter on API routes | Availability control, not identity |
| Memory integrity | HMAC-SHA256 over memory content | Not asymmetric signature or encryption |
| Inference evidence | SHA3-512 input/output digests appended to local JSONL evidence | No chain verifier, signature, or remote anchor |
| Shortcut authorization | Reads `req.sovereigntyIdentity`; unknown/missing actor is denied | No identity middleware found in the inspected Node entry point |
| Shortcut verdict | Explicitly reports `unattested`, algorithm `none`, signature status `not_implemented` | No ML-DSA or owner signature |

## Not implemented in the inspected Node runtime

- JWT validation and trusted owner identity establishment.
- Owner/machine two-key authorization and device attestation.
- ML-DSA, SLH-DSA, Ed25519, ML-KEM, or other PQC signing/key exchange.
- BLAKE3 and Argon2id.
- Encryption-at-rest for the persisted Node state JSON.
- Signed, independently verifiable, durable SCAR chain or remote anchor.
- Remote inference provider transport.

These are real implementation gaps. They must not be replaced with green status labels or described as implemented because a different subsystem contains a hash or HMAC.

## Evidence reviewed

- `backend/node/server.js`: loopback bind policy and port validation.
- `backend/node/index.js`: API routes, rate limit, validation, local inference wiring, Shortcut route registration.
- `backend/node/inference-provider.js`: loopback-only URL enforcement, timeout, redirect rejection, response-size bound.
- `backend/node/local-control-plane.js`: Shortcut authorization and explicit unattested verdict.
- `backend/node/state-store.js`: HMAC-SHA256 memory tags and plaintext JSON persistence.
- `backend/node/inference-provider.node-test.js`: deterministic transport-boundary tests.
- `.github/workflows/node.js.yml`: locked install and backend test command.
- `.github/workflows/devassist420-runtime.yml`: container health and Node/Python runtime tests.

## Verification status

The default-branch workflow runs observed during this review:
- Node.js CI run #54: completed successfully.
- DevAssist420 Runtime Verification run #56: completed successfully.
- Python package run #54: completed successfully.
- CodeQL Advanced run #54: completed successfully.

These are workflow outcomes, not proof of App Store approval, remote authentication, PQC signatures, or a production deployment.
