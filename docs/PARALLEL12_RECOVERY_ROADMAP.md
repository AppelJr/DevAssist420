# Parallel-12 Recovery and Integration Roadmap

**Owner:** Human Owner (final authority)  
**Coordinator:** DevAssist420 (routing and task coordination only)  
**Status:** ACTIVE RECOVERY — baseline established from repository source; runtime integration not yet proven  
**Working branch:** `gpt/parallel12-recovery-roadmap`  
**Protected refs:** default branches and all pre-existing agent branches remain untouched.

## Objective

Restore the existing Sovereignty federation as a connected system while preserving each repository's independent lane, authority boundary, credentials, runtime ownership, and evidence contract. This roadmap is a working implementation plan, not a seal or production-readiness declaration.

## System map

```text
                         HUMAN OWNER
                    (authority / ACCEPT-DENY)
                              |
                              v
                  IDENTITY + AUTHORIZATION
                  (distinct from provenance)
                              |
                              v
                   GENESIS — TASK ORIGIN
                   immutable task envelope
                              |
                              v
                  GATEONE — AUTHENTICATION
                  capability + policy gates
                              |
                              v
              SOVEREIGNTY-AI-GATE / RISK ENGINE
                 decision + risk assessment
                              |
                              v
                   DEVASSIST420 — ROUTER
             classify once / lane / branch / dedupe
                              |
             +----------------+----------------+
             |                |                |
             v                v                v
       PROVIDER LANES     EXECUTION LANES   AUDIT LANE
       OpenAI / xAI /     GitSovereign /    ULPA / SCAR /
       Anthropic /        approved tools    independent
       DuckAI (separate)                    verification
             |                |                |
             +----------------+----------------+
                              |
                              v
                SCAR DURABLE EVIDENCE + VERIFY
                              |
                              v
               DERIVED STATUS / OWNER DASHBOARD
                  (never an authority source)
```

## Lane registry — verified baseline

| Lane / repository | Contractual responsibility | Source-backed current state | Recovery work |
|---|---|---|---|
| `Genesis` | Originates immutable task envelopes and route events; routes, does not authorize | README states remediation against G01–G06 remains in progress on `grok-branch`; not security-approved | Inspect active branch and tests; reconcile envelope fields, expiry, policy epoch, route audit |
| `Sovereignty-AI-Gate` family | Authenticated requester, capability, policy decision | Exact intended repository/ref still needs confirmation; Q-Resist repository README fetch at default ref returned 404 | Resolve canonical repository/ref from registry; do not substitute a similarly named fork |
| `Sovereignty-Risk-Engine-Runtime-Assurance` | Risk assessment and runtime assurance | Identity, authorization, provenance separation is a required contract | Verify three distinct claims and bind request, capability, scope, policy epoch, freshness |
| `DevAssist420` | Coordinator/router; selects one primary lane and branch, deduplicates, consolidates results | README explicitly says trusted owner identity/JWT middleware and asymmetric/PQC signing are not implemented in inspected Node runtime; shortcut path is unattested | Implement branch-aware task envelope/router only after shared contracts; do not claim identity or signing exists |
| `GitSovereign` | Narrow repository execution adapter; never authority | README says append-only BLAKE3-512 ledger exists; Git operation adapter absent and operations remain BLOCKED | Implement only after GateOne receipt verifier, operation capabilities, path allowlists, and tests exist |
| `AI-SI-Universal-Loss-Prevention-Audit` | Invocation-level numeric accounting and reconciliation | `ProviderInvocationRecorder` exists for sync/async provider boundaries and writes metadata-only events to the ULPA hash-chain ledger. The GateOne bridge specifies an optional signed SCAR sink plus independent verifier; live serving-layer wiring and real GateOne key/verifier integration remain NOT_RUN/BLOCKED. B1/B2 remain documented blockers. | Wire the recorder into the actual serving adapter; bind the device-owned signed SCAR sink and independent verifier using the installed GateOne API; run restart/tamper tests; preserve null/unknown measurements. |
| `Sovereignty-AI-Studio_v1.0.1` | Owner-controlled control surface and local runtime | README identifies `DevAssist420SGHv119.html` as primary UI; canonical branch is `Collaboration`; LOCAL/HYBRID/ONLINE modes | Preserve exact dashboard source and runtime ownership; verify existing ports from live manifest before integration |
| Provider participant lanes | Isolated provider adapters; proposals carry no authority | Library documents an isolated OpenAI lane; its README says not connected to live host or GateOne and requires host-supplied SCAR metadata sink | Keep each provider independent; route proposals to Judge/GateOne; no cross-provider credentials or fallback |
| PQC / cryptographic dependencies | Actual ML-KEM / ML-DSA primitives and key handling | Repository presence alone does not establish integration or hardware-backed keys | Verify source provenance, known vectors, key persistence, algorithm identifiers, signature verification; never label software abstraction Secure Enclave |

**Registry rule:** Parallel-12 membership must be loaded from the canonical owner Library registry and reconciled with GitHub repository identity. This table is a verified partial map, not an invented complete list of twelve. Do not add forks, upstream repositories, or vendor mirrors as writable lanes.

## Shared contracts to converge

1. **TaskEnvelope:** stable task/request ID, owner request reference, target repository ID, lane, branch, scope, policy epoch, expiry, idempotency key, evidence references.
2. **Identity / Authorization / Provenance:** separate claims and separate fields. A signer or commit author is not automatically the requester or authorized principal.
3. **Capability:** explicit capability ID, operation, repository, path allowlist, branch, and bounded scope.
4. **Decision:** immutable policy decision. An execution or evidence failure must never rewrite a prior ALLOW.
5. **Execution outcome:** NOT_STARTED, COMPLETED, ERROR_POSSIBLE_PARTIAL_EFFECT, or UNRESOLVED.
6. **Evidence outcome:** APPENDED, APPEND_FAILED, or PENDING_RECONCILIATION. Authorization event precedes execution; result event is separate.
7. **SCAR:** canonical serialization, monotonic sequence, predecessor linkage, durable append/fsync, signature envelope, restart verification. SHA3-512 digest, Ed25519 signature, and ML-DSA signature are distinct evidence fields; a digest is not a signature.
8. **ULPA:** metadata-only invocation records; opaque refs; provider/model identity; measured numeric values only; PENDING/UNVERIFIABLE preserved.
9. **Dashboard:** derived status only; never grants authority or claims live health without successful probes.

## Implementation phases and exit gates

### Phase 0 — Rehydrate and baseline (in progress)
- [x] Recover core lane responsibilities from Library and repository READMEs.
- [x] Confirm AppelJr as the GitHub target for this work.
- [x] Create dedicated roadmap branch; leave default branch untouched.
- [ ] Retrieve canonical Parallel-12 registry and architecture anchors; reconcile exact twelve members.
- [ ] Snapshot active PRs, branches, workflow runs, and default-branch identities for each confirmed member.
- **Exit:** complete twelve-member registry with repository IDs, default refs, owner lanes, active branches, and evidence baseline.

### Phase 1 — Contract convergence
- [ ] Publish versioned TaskEnvelope and capability schema in the canonical contract owner repository.
- [ ] Define immutable AuthorizationDecision + separate ExecutionOutcome + EvidenceOutcome.
- [ ] Define identity/authorization/provenance separation and expiry/freshness rules.
- [ ] Define event schema and SCAR append/verify interface.
- **Exit:** schemas meta-validate; cross-language fixtures agree; invalid fixtures are rejected.

### Phase 2 — Core control path
- [ ] Genesis emits and validates task envelopes.
- [ ] GateOne authenticates verifier-owned identity and capability.
- [ ] Policy/Risk returns immutable, request-bound decision.
- [ ] DevAssist420 routes once to one primary lane; conflict detection and idempotency enforced.
- **Exit:** integration tests prove forged, expired, wrong-tool, wrong-capability, wrong-workspace, and wrong-policy claims deny.

### Phase 3 — Execution and audit path
- [ ] GitSovereign accepts only verified narrow operation receipts.
- [ ] Provider lanes emit metadata-only invocation records to ULPA.
- [ ] ULPA reconciles invocation-level evidence without estimates becoming billed facts.
- [ ] SCAR records authorization before execution and result after execution; failed result append preserves ALLOW/COMPLETED and opens reconciliation.
- **Exit:** durable ledger survives restart; tamper test rejects; independent verifier reproduces chain result.

### Phase 4 — Runtime and dashboard restoration
- [ ] Verify actual runtime manifest and canonical owner dashboard file.
- [ ] Probe only configured loopback services; retain existing owners and ports (9897/9898/9899 where confirmed).
- [ ] Connect dashboard to a read-only derived status adapter.
- [ ] Exercise startup, health loss, recovery, and restart behavior.
- **Exit:** real probes and end-to-end task trace visible; dashboard remains non-authoritative.

### Phase 5 — Federation verification and seal
- [ ] Run each repository's native tests and security gates.
- [ ] Run cross-repository contract and end-to-end tests.
- [ ] Verify signatures, digest bindings, SCAR chain, and provenance independently.
- [ ] Reconcile every failure and quarantine unproven artifacts.
- [ ] Produce final owner review packet and explicit scoped ACCEPT.
- [ ] Seal only after all required gates PASS and SCAR final seal verifies.
- **Exit:** no required gate is NOT_RUN/FAIL/BLOCKED; seal digest binds artifact, receipt, and final seal; deployment authorization remains separate.

## Working rules

- One primary implementer owns each file scope; independent reviewers may inspect disjoint scopes.
- No writes to default/protected branches. Dedicated lane branches and PRs only.
- Never delete, overwrite, force-update, or repurpose another lane's branch.
- Never modify a fork or upstream/vendor repository unless it is explicitly established as owner-controlled and writable for this task.
- No secrets, tokens, private keys, prompts, completions, or direct personal data in source control or SCAR.
- No fake PASS. Use PASS only after the corresponding test/probe actually runs; otherwise NOT_RUN, BLOCKED, UNPROVEN, or INSUFFICIENT_EVIDENCE.
- A successful README/PR update is documentation evidence, not runtime integration evidence.
- Owner ACCEPT for implementation does not authorize merge, deployment, key rotation, or protected-branch mutation.

## Current disposition

**Roadmap implementation:** this document is being added on a dedicated DevAssist420 branch.  
**Federation connectivity:** NOT_PROVEN.  
**Live device bridge health:** NOT_RUN from this GitHub operation.  
**Cross-repository tests:** NOT_RUN.  
**Seal:** NOT_SEALED.  
**Production readiness:** NOT_ESTABLISHED.
