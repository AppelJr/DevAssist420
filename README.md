

## Provider-Machine Accountability — 2026-12-22

### Assistant execution principal

All actions initiated by the AI assistant in this repository's workflow MUST be attributed to the distinct machine principal:

```text
principal_type: provider-machine
principal_id: provider-machine:openai/chatgpt
display_label: Provider Machine
human_owner: Derek (owner authority; not the machine signer)
github_actor: AppelJr
```

This label identifies the acting provider/runtime role. It does not claim that the assistant is a human owner, GitHub account, repository owner, or holder of the owner's private key.

### Identity, authorization, and provenance

These are separate fields and MUST NOT be collapsed:

- **Identity:** `provider-machine:openai/chatgpt` (the executing provider-machine principal).
- **Authorization:** the owner-approved task decision, policy version, capability, scope, expiry, and revocation state.
- **Provenance:** provider, exact model identifier when available, runtime/session identifier, tool/action name, repository, branch, base/head commit, and evidence references.

Coordinator assignment is not authorization. A provider-machine principal MUST fail closed when authorization is missing, expired, revoked, out of scope, or unverifiable.

### Required action receipt

Each externally visible assistant operation that changes project state MUST emit an append-only receipt containing at least:

```json
{
  "record_type": "PROVIDER_MACHINE_ACTION",
  "principal_type": "provider-machine",
  "principal_id": "provider-machine:openai/chatgpt",
  "provider": "OpenAI",
  "model": "exact-model-id-or-UNAVAILABLE",
  "action": "repository_write",
  "repository": "AppelJr/DevAssist420",
  "branch": "dedicated-branch",
  "authorization_ref": "owner-decision-reference",
  "provenance_ref": "tool-and-runtime-evidence",
  "result": "PASS|FAIL|NOT_RUN|BLOCKED|UNPROVEN",
  "timestamp_utc": "RFC3339"
}
```

The receipt MUST NOT contain prompts, completions, credentials, private keys, or other private content. ULPA invocation accounting remains separate and records one event per provider invocation with opaque references only.

### Signing-key assignment and current status

The provider-machine principal is assigned the **role label** above. Its cryptographic key is **NOT_PROVISIONED** in this repository/runtime as of this documentation update.

- The human owner's Ed25519 key remains owner-controlled and MUST NOT be copied, impersonated, or relabeled as a provider-machine key.
- A separate provider-machine Ed25519 keypair MUST be generated in the authorized runtime or HSM/enclave; the private key MUST never be committed to Git or placed in README/configuration.
- The public key, fingerprint, key identifier, algorithm, validity interval, revocation reference, and verifier policy must be registered before any receipt is marked cryptographically signed.
- Until provisioning and independent verification complete, receipts are attributable records but are **UNSIGNED / UNPROVEN**, not sealed SCAR evidence.

### Owner-supplied device evidence

The owner supplied a December 22, 2026 terminal transcript reporting:
- SHA3-512 digest calculation for `/root/sovereignty-stack-example.md`;
- successful OpenSSH Ed25519 verification in namespace `file`;
- successful verification of the detached SCAR receipt in namespace `scar`;
- successful verification of `/root/scar-final-seal.json.sig` in namespace `scar`;
- final seal manifest SHA3-512: `2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471`;
- final seal signature-file SHA3-512: `cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902`.

The transcript reports the signer as `Derek` and fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0`. This is owner evidence for those named artifacts only. It is not the provider-machine key, does not sign GitHub commits, and does not prove that this Node runtime emits signed SCAR records.

### Verification boundary

This README update documents the accountability contract; it does not claim that runtime instrumentation, provider-machine key provisioning, signed action receipts, ML-DSA attestation, or independent SCAR anchoring have been implemented. Those capabilities remain **NOT_IMPLEMENTED / NOT_PROVISIONED** until source changes, runtime tests, and independent signature verification establish them.
