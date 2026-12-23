# Sovereignty Lifecycle Contract v1.0

**Status:** ACCEPTED FOR IMPLEMENTATION; conformance tests are not production integration evidence.
**Scope:** shared event, authorization, transition, evidence, and adapter boundary across Risk Engine, DevAssist420, and GitSovereign.
**Authority:** the Human Owner is the only final decision authority. Coordinator/model output is never authorization.

## 1. Non-negotiable invariants

1. Identity, authorization, and provenance are separate typed records. Never collapse them into a single signer, actor, or SCAR field.
2. Evidence is not permission. A valid hash, signature, task envelope, model response, or prior ACCEPT does not independently grant execution.
3. Every execution adapter requires a current ALLOW decision bound to the exact actor, capability, resource scope, task digest, policy epoch, and expiry.
4. DENY cannot reach an execution adapter. DISCUSS transitions to HUMAN_REVIEW and cannot be coerced into ACCEPT.
5. Human ACCEPT is a decision on a proposal, not a deployment grant. Deployment and network egress require separate, scoped capabilities and explicit authorization.
6. Unknown, malformed, stale, replayed, unverifiable, or incomplete state is quarantined or isolated with a durable evidence outcome. No silent fallback.
7. Event records contain metadata and digests only; never prompts, completions, credentials, tokens, or private payloads.
8. Retry/recovery preserves transaction identity, source provenance, idempotency key, and prior evidence references.

## 2. Lifecycle

`CREATED → HYDRATED → ROUTED → ORCHESTRATED → CAPABILITY_CHECKED → PROVISIONING_APPROVED → RUNTIME_ALLOWED → EXECUTION_STARTED → EXECUTION_COMPLETED → VALIDATED → SEALED → DEHYDRATED`

Exceptional paths:
- Any denial or integrity failure → `QUARANTINED` or `ISOLATED`.
- `DISCUSS` → `HUMAN_REVIEW`; only a new, attributable decision may resume the lifecycle.
- Recovery after review or approved remediation → `RECOVERED`; recovery re-enters at `HYDRATED` or `ROUTED` with the original transaction and provenance references.
- `DEHYDRATED` may begin a new hydration cycle. It does not authorize replay or execution.

The transition graph and guards are normative. Implementations may add internal states, but may not weaken these edges or guards.

## 3. Authorization gate

An execution transition is valid only when all are true:
- `authorization.decision == ALLOW`;
- `authorization.granted_to_identity_id == identity.identity_id`;
- a non-empty `authorization_id`, `capability_id`, and scope set are present;
- the task/resource digest matches the authorization receipt;
- policy epoch and expiry are current;
- replay protection has accepted the authorization ID for this audience and transaction.

`DENY` is terminal for that attempt. `DISCUSS` requires `HUMAN_REVIEW`. `NOT_EVALUATED` cannot execute.

A network operation additionally requires `network_authorized=true`, a network capability, and an explicit destination scope. TLS establishment is transport protection, not permission to transmit.

A deployment additionally requires `deployment_authorized=true`, a distinct `deployment_authorization_id`, and a deployment-scoped capability. An ordinary owner ACCEPT must leave deployment authorization false.

## 4. Event and SCAR envelope

The canonical JSON Schema is `schemas/lifecycle-event-v1.schema.json`; the structural fixture is `tests/fixtures/lifecycle-event-v1.json`.

Every event has:
- `identity`: who created/caused the event;
- `authorization`: whether that identity may perform this capability, under which scope and policy epoch;
- `provenance`: where the input/artifact came from and which process produced it;
- `payload_digest`: digest reference only, not payload content;
- `previous_hash`, `hash_profile`, and `evidence_hash`: chain evidence;
- `signature_ref`: detached signature reference, never an embedded private key or credential.

Hash algorithms are explicitly identified per ledger profile. SHA-256 and BLAKE3-512 are not interchangeable and must never be silently substituted. A hash chain is integrity evidence, not a signature, authorization system, Merkle proof, or remote anchor.

## 5. Hash-then-Copy persistence protocol

For file-backed persistence:
1. Validate the event and canonicalize the exact UTF-8 bytes under the declared canonicalization profile.
2. Compute the declared digest over those exact bytes before copying.
3. Write to a newly created, permission-restricted temporary destination; flush and fsync.
4. Read the destination bytes back and recompute the digest. A mismatch is an integrity failure.
5. Atomically publish the verified record, fsync the containing directory, then append/commit the chain reference.
6. Re-read and verify sequence, previous hash, and event hash before reporting durable success.

For transactional databases, use an equivalent transaction plus independent read-back verification. An interrupted or partially persisted write must be detectable and must never be reported as committed. Signatures are detached and verified independently from the hash chain.

## 6. Adapter boundary

- Router: creates a task reference; it cannot grant authority.
- Orchestrator: schedules only the authorized task; retries preserve idempotency.
- Capability/Provisioning/Runtime gates: evaluate policy and issue explicit decisions; unknown is deny.
- Bus: transports only an already-authorized envelope; it cannot widen scope.
- Execution adapter: checks receipt binding again immediately before side effects.
- Validator: independently validates result and evidence; it cannot retroactively authorize execution.
- SCAR: records each material transition and the final result; it is append-only.
- Independent verifier: checks schema, canonical bytes, chain, signature references, sequence, replay, and cross-record binding.

## 7. Conformance requirements

A component is conformant only when executable tests demonstrate:
- schema rejection of missing or malformed identity/authorization/provenance;
- separation of identity, authorization, and provenance;
- legal transition graph and rejection of illegal transitions;
- DENY and DISCUSS never reach execution;
- ACCEPT alone never authorizes deployment;
- network transmission requires explicit destination-scoped authorization;
- task, actor, capability, resource, policy epoch, expiry, and replay binding;
- idempotent retry without provenance loss;
- partial-write detection and read-back verification;
- independent detection of tampered, missing, reordered, replayed, or unsigned evidence.

A passing contract test validates only the tested contract implementation. It does not prove production adapter binding, live federation, HSM use, key custody, or deployment readiness.

## 8. Change control

This contract is implemented on dedicated branches. No merge to `main`, protected-branch mutation, production activation, network exposure, or deployment is authorized by this ACCEPT. Those actions require separate explicit owner authorization after independent verification.
