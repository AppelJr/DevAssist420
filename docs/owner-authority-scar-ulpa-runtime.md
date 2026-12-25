# Owner authority, SCAR, and ULPA runtime integration

## Runtime path

```text
HTTP request
   |
   v
AuditRuntime.beginTurn
   |  session_ref / turn_ref / turn_sequence
   v
Existing route and capability handling
   |
   +---- authorization decision (Shortcut route)
   |
   v
auditedInfer
   |  SCAR invocation-start record before the call
   |  one ULPA event around each actual inference-adapter call
   v
Provider adapter
   |
   v
ULPA JSONL + SCAR cross-reference
   |
   v
AuditRuntime.completeTurn
```

The HTTP middleware is installed before CORS, rate limiting, and body parsing. It therefore captures preflight, rejected, rate-limited, malformed-body, successful, and failed HTTP requests. A process interruption may leave a TURN_STARTED record without a completion record; this is an incomplete turn, not a pass.

## Session and turn identifiers

- The client may send a stable opaque `X-Sovereignty-Session` value for every request in the same session.
- A trusted Express `req.sessionID` or `req.session.id` takes precedence when present.
- If neither exists, the middleware creates a session UUID and returns it in an HTTP-only, SameSite=Strict `sovereignty_session` cookie so subsequent same-origin requests retain the same session enumeration.
- Turn sequence is recovered from the existing SCAR chain when the process restarts.
- These identifiers are correlation metadata only. They are not identity credentials and do not grant authorization.

## Evidence storage and endpoints

Environment overrides:

- `DEVASSIST_SCAR_PATH`: SCAR JSONL path.
- `DEVASSIST_ULPA_PATH`: ULPA invocation JSONL path.

Default storage is under:

`$HOME/Admin/On Device Memory Storage/audit/`

The writer uses restrictive directory/file permissions, append mode, fsync, and a per-file lock directory with bounded waiting and stale-owner recovery. New SCAR events use BLAKE3-512. Existing records explicitly marked SHA3-512 are verified as legacy history and remain byte-for-byte unchanged; the first BLAKE3-512 event links to the prior event hash. ULPA continues to use its separate SHA-256 accounting chain so its envelope remains compatible with the existing Python `HashChainLedger`. Existing chain corruption refuses further appends. These local chains are tamper-evident integrity evidence, not signer authenticity. The DevAssist Node SCAR sink is still unsigned and is not yet the GateOne signed SCAR sink.

Read-only endpoints:

- `GET /api/audit/report` (includes a per-session/per-turn report with `VERIFIED`, `UNVERIFIABLE`, `PENDING`, `INCOMPLETE`, `NOT_APPLICABLE`, `FAIL`, or `QUARANTINE` status)
- `GET /api/audit/scar`
- `GET /api/audit/ulpa`

The report uses USD as the reporting currency and enumerates every observed HTTP turn. Turns without a provider invocation are `NOT_APPLICABLE`, not zero-cost. Missing usage or billing remains null and `UNVERIFIABLE`; it is never converted to zero. A provider start without a completion record remains `PENDING` or `INCOMPLETE`. A verified total is emitted only when every invocation in the report has verified invocation and billing evidence.

## Explicit security boundaries

This change does **not** claim:
- ML-DSA-87 or Ed25519 signatures on these new Node ledger entries;
- BLAKE3 digests;
- a hardware-backed owner key or authenticated owner override;
- that request-supplied Shortcut identity fields are cryptographically verified;
- that the local inference adapter exposes authoritative provider/model usage or billing;
- that every external provider route in other services is connected to this recorder.

The evidence records identify creator, authorization, and provenance as separate fields. Until the hardware-backed owner-attestation verifier and signed SCAR sink are connected, signature status remains NOT_CONFIGURED and owner verification remains UNVERIFIED.

## Verification commands

```sh
npm test
```

The tests cover hash-chain append and tamper detection, per-turn and per-session correlation, restart sequence recovery, invocation event emission, and unknown USD billing.