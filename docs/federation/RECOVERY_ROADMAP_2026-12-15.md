# Sovereignty Federation Recovery Roadmap

**Version:** 1.0.0  
**Updated:** 2026-12-15  
**Coordinator repository:** `AppelJr/DevAssist420`  
**Execution model:** symmetric parallel lanes; one owner per file scope; coordinated versioned contracts; branch-and-PR delivery.

## Mission

Recover and reconnect the existing Sovereignty federation so each repository performs its assigned responsibility and interoperates through explicit, versioned contracts. This roadmap is an execution register, not proof that any runtime is currently healthy.

## Authority and change controls

- Human Owner retains final authority.
- DevAssist420 classifies, routes, assigns branches/scopes, prevents duplicate execution, and consolidates results. It does not grant authority.
- Policy and risk gates evaluate requests before execution.
- Identity (creator), Authorization (permission), and Provenance (source/process) remain separate.
- Each repository has an independent working lane and evidence trail.
- No direct writes to protected `main`, no merges, and no deployment under this recovery tranche. Use dedicated branches and draft PRs.
- No secrets, tokens, master keys, or private keys in repositories.
- Do not modify upstream/vendor cryptography repositories as part of federation wiring.
- Cross-repository commits are not atomic. A versioned manifest coordinates independent commits and PRs.

## Federation lane map

| Lane | Repository | Responsibility | Initial recovery work |
|---|---|---|---|
| 01 | `AppelJr/Genesis` | Genesis gate / root trust and bootstrap | Reconcile root trust contract, identity handoff, and policy bootstrap. |
| 02 | `AppelJr/gateone` | Gate.One enforcement boundary | Reconcile JWT principal, capability, policy decision, attestation, and deny semantics. |
| 03 | `AppelJr/Sovereignty-AI-Gate` | Governance and policy gate | Align policy vocabulary, risk gate, owner decision, and decision evidence. |
| 04 | `AppelJr/Sovereignty-Risk-Engine-Runtime-Assurance` | Runtime assurance and independent verification | Bind identity/authorization/provenance separately; validate authorization and execution outcome model. |
| 05 | `AppelJr/Grok-4.8-ChatGPT-6.2-Claude-5.5-Skeleton-1` | Multi-provider/model integration lane | Provider-neutral routing contracts; no model catalog embedded in policy enforcement. |
| 06 | `AppelJr/ISO-UNC-AI-1` | Compliance/control mapping | Map controls to verifiable implementation evidence and gaps. |
| 07 | `mldsa-native` (upstream dependency) | ML-DSA implementation dependency | Dependency verification only; no upstream README/source edits in this project. |
| 08 | `AppelJr/GitSovereign` | Git governance and evidence ledger | Verify append-only SCAR, signer policy, chain validation, and repository inspection boundaries. |
| 09 | `AppelJr/every-cloud-for-everyone` | Provider/cloud portability | Align provider-neutral capability and deployment descriptors; preserve explicit network permissions. |
| 10 | `AppelJr/DevAssist420` | Coordinator, router, integration registry | Own federation manifest, task envelope, lane ownership, conflict control, and consolidated status. |
| 11 | `AppelJr/NeuralScene-iOS` | iOS/device interface lane | Reconcile device-side identity, bridge interfaces, and owner-visible status without leaking private data. |
| 12 | `AppelJr/Sovereignty-AI-Studio_v1.0.1` | Studio/runtime assembly and operator interface | Reconcile service composition and dashboard adapter boundaries; preserve existing dashboard artifacts. |

### Supporting lane

- `AppelJr/AI-SI-Universal-Loss-Prevention-Audit` (ULPA) is a supporting accounting/audit service, not a thirteenth federation member. One event per provider invocation; no prompt/content capture; verified-only cost and waste claims.

## Shared integration contract

Every cross-lane integration must preserve this sequence:

```text
Human Owner / Authority
        |
        v
Identity -> Policy -> Capability -> Gate
        |
        v
Authorized execution adapter (lane-owned)
        |
        +------> Execution outcome
        |
        v
SCAR authorization event (durable before execution)
        |
        v
SCAR execution-result event (separate append)
        |
        v
Independent verifier -> read-only projection
```

### Required event distinctions

- Authorization decision is immutable once evaluated. An evidence failure cannot rewrite ALLOW into DENY.
- Execution outcome is independent: NOT_STARTED, COMPLETED, FAILED, or PARTIAL_EFFECT_POSSIBLE.
- Evidence outcome is independent: RECORDED, APPEND_FAILED, or UNVERIFIED.
- If the result append fails after a completed handler: preserve Authorization=ALLOW, Execution=COMPLETED, Evidence=APPEND_FAILED, Governance=UNRESOLVED_PENDING_RECONCILIATION.
- Every authorization request binds `request_id`, `principal_id`, `tool`, `capability_id`, canonical `workspace`, and `policy_version`.
- Verifier-owned cryptographic validation is mandatory; a caller-supplied attestation object is not trusted by itself.
- Filesystem-capable bindings declare path fields explicitly. Validate arguments, normalize paths under the canonical root, then evaluate policy. Reject root mismatch, traversal, absolute escape, symlink escape, and containment errors.
- SCAR append must be durable, concurrency-safe, restart-verifiable, and fail closed before handler invocation. A post-execution evidence failure is unresolved evidence, not proof that execution did not happen.

## Parallel work protocol

Each task is represented by a stable envelope containing:

- `task_id`, `parallel_group`, `lane`, `primary_owner`, `reviewers`
- `repository`, `base_ref`, `working_branch`, `file_scope`
- `contract_version`, `dependencies`, `conflicts_with`
- `authorization_ref`, `policy_version`, `write_policy`
- `verification_plan`, `evidence_ref`, `status`

Rules:
1. One primary implementer owns each file scope at a time.
2. Independent scopes can proceed in parallel; overlapping scopes are serialized.
3. Reviewers inspect independently and do not silently take ownership.
4. Each repository produces its own branch, commit, PR, and test evidence.
5. DevAssist420 consolidates; governance reconciles; owner decides integration.
6. A missing or failed lane remains explicit; no synthetic all-green federation status.

## Recovery phases and exit criteria

| Phase | Work | Exit criterion | Status |
|---|---|---|---|
| R0 — Rehydrate | Recover project registry, prior decisions, lane ownership, existing PRs, and source evidence | Registry reconciled against current AppelJr repositories | IN_PROGRESS |
| R1 — Contract baseline | Publish versioned event schema, task envelope, capability binding, and outcome model | Schema reviewed and contract tests pass | NOT_STARTED |
| R2 — Lane reconciliation | Inspect each lane's current default branch, open PRs, CI, interfaces, and known gaps | Twelve lane reports plus ULPA supporting report | NOT_STARTED |
| R3 — Parallel implementation | Implement only lane-owned contract adapters and missing tests on dedicated branches | Each lane has scoped implementation PR and test evidence | NOT_STARTED |
| R4 — Integration | Connect policy/gate, coordinator routing, execution adapters, SCAR, ULPA, and projections | Cross-repository contract tests pass against pinned commits | NOT_STARTED |
| R5 — Runtime recovery | Restore authorized service composition and existing bridge/dashboard interfaces | Actual health and dispatch probes pass; owner dashboard preserved | NOT_STARTED |
| R6 — Independent verification | Restart/replay, tamper, negative authorization, failure injection, and evidence reconciliation | Independent verifier reports exact results | NOT_STARTED |
| R7 — Owner integration decision | Present consolidated evidence and deployment assessment | Explicit owner ACCEPT/DENY/DISCUSS; deployment separately authorized | NOT_STARTED |

## Acceptance gates

- No lane is marked PASS without a recorded execution result and reproducible evidence.
- NOT_RUN, BLOCKED, UNPROVEN, INSUFFICIENT_EVIDENCE, STALE, and FAIL remain distinct.
- No blanket "local-only" blocker: authorized network functionality remains available when policy permits.
- PQC claims require actual ML-DSA-87/FIPS 204 verification, not a placeholder or algorithm label. Where the SCAR profile requires companion signing, verify Ed25519 separately.
- Digest labels must match the actual implementation; BLAKE3 must not be represented by SHA-256 or SHA3-512.
- ULPA accounting must reconcile provider invocation counts and authoritative billing evidence; retries are not a savings proxy.
- Dashboard health is not authority, and a successful health endpoint is not proof of end-to-end dispatch.
- Production readiness is NOT_ESTABLISHED until R6 passes and the owner separately authorizes deployment.

## Current verified baseline (2026-12-15)

- AppelJr GitHub repository listing returned the named federation repositories and supporting ULPA repository.
- Twelve documentation-only SCAR evidence PRs were previously created and their README markers read back. They are documentation changes, not runtime integration proof.
- This roadmap is being added to DevAssist420 on branch `federation/recovery-roadmap-20261215`.
- Current CI, PR mergeability, runtime health, and end-to-end dispatch have not yet been verified by this roadmap update.

## Immediate execution queue

1. Publish this roadmap and a machine-readable lane registry in DevAssist420.
2. Pin contract version `sovereignty-federation/1.0.0` and define schemas/tests for task envelopes and decision/execution/evidence outcomes.
3. Reconcile current PRs and branch heads across the twelve lanes; never overwrite existing branches.
4. Begin with the coordinator + risk/gate contract seam, then propagate the same pinned contract to each lane in parallel.
5. Add a cross-repository verification workflow that consumes explicit repository/ref pins and reports per-lane results without merging or deploying.
