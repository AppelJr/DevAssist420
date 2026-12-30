# DevAssist420 Runtime Security Status

**Reviewed default-branch commit:** `b23e1e06690a02f689899344476cd23a80c7a80f`

This is a source-level status record, not a certification or production-readiness declaration.

## Verified in the inspected Node runtime

| Area | Observed behavior | What it does not prove |
|---|---|---|
| Bind boundary | Loopback by default; explicit container bind is separately gated | No JWT authentication or remote trust |
| Inference | Requires configured HTTP loopback endpoint; rejects remote provider URLs and redirects | No external provider integration |
| Input controls | Bounded chat/Shortcut inputs, Express validation, request limits | No caller identity |
| Rate limiting | Express rate limiter on API routes | No authorization |
| Memory integrity | HMAC-SHA256 memory tags | Not encryption, owner signature, or public-key attestation |
| Inference evidence | SHA3-512 input/output digests in local JSONL | Not signed, chained, fsync-durable, or externally anchored |
| Shortcut authorization | Requires trusted upstream `req.sovereigntyIdentity`; absent identity fails closed | No trusted Keycloak/JWT middleware is mounted |
| Verdict | `algorithm: none`, `signature_status: not_implemented` | No ML-DSA signature or attestation |
| Evidence identifier | `evidence_event_id`, status `UNSIGNED_LOCAL_JSONL` | Not a SCAR signature or verification receipt |
| State persistence | JSON state persisted locally | No encryption-at-rest |

## Not implemented in the inspected Node route

- JWT signature, issuer, audience, expiry, and claim verification.
- Trusted owner identity middleware and owner/machine two-key authorization.
- ML-DSA-87 signing and independent signature verification.
- Signed SCAR chain, durable journal, authenticated trust bundle, or external anchor.
- Encryption-at-rest for the persisted Node state JSON.
- Remote inference provider transport or remote API authentication.

Other Python or native cryptographic modules must be audited independently; their presence in the repository does not make them active in the Node Shortcut route.

## Schema consistency

The authorization schema now describes the runtime's actual unsigned evidence event and unattested verdict. It does not permit the current route to claim `ML-DSA-87/verified` without a future contract change and real verifier evidence.

## Observed workflow evidence

For the reviewed commit, these workflows completed successfully:
- Node.js CI #85
- Python package #86
- DevAssist420 Runtime Verification #46
- DevAssist420 iOS Simulator Build #87

Workflow success is scoped to the actual jobs and tests. It is not App Store approval, cryptographic attestation, remote authentication, or production deployment.
