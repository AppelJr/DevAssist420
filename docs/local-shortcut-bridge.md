# Local Shortcut bridge and safety contract

The local Shortcut route is a governed interaction path, not a direct model pass-through or a general-purpose shell.

```text
VoiceOver / Voice Control / Shortcut / touch / keyboard
  -> local DevAssist420 router
  -> owner-session identity check
  -> GateOne task-bound authorization receipt
  -> provider policy + Behavioral Safety Governor
  -> permitted local inference adapter
  -> BLAKE3-512 SCAR event + per-invocation ULPA record
  -> release decision
  -> accessible spoken/text result
```

## Authorization contract

Every protected inference operation requires all of the following:

- A valid owner-session proof for the active session.
- Genesis `sovereignty.genesis.task-envelope.v3` and its exact task payload.
- A raw 128-character lowercase BLAKE3-512 task digest.
- A GateOne receipt verified by the existing GateOne CLI for audience `devassist420`.
- A real ML-DSA-87 receipt signature and verified claims bound to task ID, digest, owner identity, capability, scope, and expiry.
- A durable SCAR event recorded before a result is returned.

The local session proof is an identity/session control. It is not a replacement for GateOne authorization. GateOne is the sole final authorization issuer; DevAssist420 coordinates execution and cannot mint authority.

## Execution boundaries

- Local inference is not command execution.
- Voice transcription is an input proposal, never owner approval.
- Speech synthesis is feedback, never authorization.
- Provider-policy changes and local-tool execution require their own task-bound GateOne capabilities and receipts.
- The checked-in `offline_tool_dispatcher.py` is a test-only `/bin/echo` fixture. It is not a production command adapter and must not be reported as real execution.
- No arbitrary shell or generic code-execution endpoint is enabled by this contract.
- If a governed council, release verifier, production tool adapter, signer, or durable evidence sink is not bound, output or execution must remain withheld with an explicit BLOCKED/YANK/NOT_RUN result.

## Evidence and cryptography

- New SCAR chain entries use BLAKE3-512.
- Historical SHA-256 records are verification-only; they are not rewritten or silently treated as BLAKE3.
- ULPA remains a separate per-provider-invocation accounting record. Its hash profile does not replace the SCAR chain hash.
- PQC verdict metadata is ML-DSA-87 only. No signature is fabricated when a real local signer is unavailable.
- A successful unit test or GitHub workflow does not prove live device execution, production key custody, or independent signature verification.

## Accessibility

The bridge must preserve the user's chosen input/output modality. Piper's native iOS/macOS app supplies system voices for VoiceOver and Spoken Content after the user downloads and selects voices. DevAssist420 should use native system speech APIs; it must not require the user to type into a terminal. A recognized voice command still requires the separate GateOne owner-approval path.
