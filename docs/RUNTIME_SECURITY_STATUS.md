# DevAssist420 Runtime Security Status

**Scope:** Integration branch `integration/lifecycle-contract-v1-20261222`. This is a source-level status record; branch CI and live device integration are separate verification gates. It is not a certification or deployment claim.

## Implemented in this branch

| Control | Observed implementation | Boundary |
|---|---|---|
| API binding | Loopback by default; optional container bind requires explicit environment flag | Not remote authentication |
| GateOne authorization | Chat, Shortcut, memory mutation/query, model selection, and runtime configuration routes require a GateOne v2 receipt | Fails closed if verifier or trust configuration is unavailable |
| Receipt verification | Node adapter invokes the existing GateOne `scripts/verify_authorization_receipt.py` using `spawn`, no shell, bounded input/output, timeout, pinned repo path | Requires trusted ML-DSA-87 public key, GateOne trust DB, liboqs, and configured local GateOne checkout |
| Task binding | Genesis v3 envelope, raw 128-hex BLAKE3-512 digest, target, intent, capability, scope, audience, and full request input are checked against the signed task payload | GateOne CLI verifies receipt and payload digest; Node middleware checks request/payload equality |
| Local policy | Shortcut route uses GateOne-verified claims and a separate SafetyGovernor risk check; caller actor labels and override flags do not authorize | Safety decision can deny; it cannot grant authority |
| SCAR turn/authorization/invocation records | Local append-only SCAR chain writes BLAKE3-512 for new events | Hash-chain integrity only; local DevAssist records are not signed |
| ULPA invocation accounting | Separate SHA-256 accounting chain; provider invocation is preflighted, started, and recorded; failed evidence append blocks further work | Not a SCAR hash chain and not a replacement for GateOne SCAR |
| Evidence failure behavior | SCAR start, GateOne authorization evidence, and invocation-start append failures block execution; post-invocation evidence failure is surfaced with execution status | A provider call already made cannot be undone |
| Memory integrity | HMAC-SHA256 tags over memory content | Not asymmetric signature or encryption |

## Required local verifier configuration

The Node adapter reuses the GateOne verifier CLI; it does not implement a second ML-DSA verifier. Configure these process environment values from trusted local provisioning:

- `GATEONE_REPO_ROOT` — absolute path to the existing GateOne checkout.
- `GATEONE_RECEIPT_VERIFIER_PATH` — optional absolute path to `scripts/verify_authorization_receipt.py`; if omitted, that path under the repo root is used.
- `GATEONE_PYTHON` — optional Python executable; defaults to `python3`.
- `GATEONE_MLDSA87_PUBLIC_KEY_B64` — owner-authorized receipt verification key.
- `GATEONE_TRUST_DB_PATH` — GateOne replay/trust database path.
- `OQS_INSTALL_PATH` — liboqs installation path required by the current GateOne verifier.

These values are not accepted from HTTP request bodies. Missing or invalid configuration denies protected operations.

## Cryptographic separation

- Genesis v3 task digest: BLAKE3-512, raw 128 lowercase hexadecimal characters.
- GateOne authorization receipt: BLAKE3-512 task binding and ML-DSA-87 signature.
- GateOne SCAR event chain: BLAKE3-512 for new events; historical SHA3-512 records remain read/verify-only. The inspected GateOne SCAR event signer is Ed25519.
- DevAssist local SCAR chain: BLAKE3-512 integrity chain, unsigned.
- ULPA accounting chain: SHA-256, separate accounting ledger.
- Local inference input/output fingerprints: SHA3-512 content fingerprints; they are not the SCAR chain hash.

No algorithm substitution or cross-ledger migration is implied.

## Remaining implementation and verification gaps

- Provisioning and live invocation of the GateOne verifier on each supported device/OS.
- Independent verification of DevAssist local SCAR chain signatures; local DevAssist events are currently unsigned.
- Durable restart-time verification and external anchoring of the DevAssist local SCAR chain.
- Encryption-at-rest for persisted Node state JSON.
- Remote API authentication; the API remains loopback-first and does not claim a JWT-authenticated remote session.
- End-to-end provider usage/billing evidence reconciliation beyond the ULPA metadata ledger.
- Cross-platform native execution adapters and assistive-technology validation.
- Full end-to-end CI across Genesis, GateOne, Sovereignty-AI-Gate, Risk Engine, DevAssist420, GitSovereign, and ULPA.

## Verification status

**NOT YET VERIFIED ON THIS BRANCH.** Source changes are present, but CI must pass on the current PR head, and the real GateOne verifier must be exercised with owner-provisioned keys and the persistent trust database. A test verifier fixture is not production cryptographic evidence.

