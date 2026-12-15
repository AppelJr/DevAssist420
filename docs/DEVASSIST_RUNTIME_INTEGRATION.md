# DevAssist420 Runtime Integration

## Runtime topology

```text
iOS application
    |
    | /api/v1/chat, /api/v1/health
    v
127.0.0.1:9897  Node API
    |
    | DEVASSIST_INFERENCE_URL (required)
    v
Loopback-only inference service
    |
    v
Normalized response
```

The Node API binds to loopback only and defaults to port 9897. Non-loopback
`HOST` overrides are rejected. Browser CORS defaults to the local dashboard on
port 9898; additional origins must be explicitly configured. The Python
`SovereignAPIProvider` defaults to `http://127.0.0.1:9897/api/v1`.
Set `SOVEREIGN_API_URL` to override the API base URL. The Node API listens on
`127.0.0.1:9897` by default; `HOST` and `PORT` may be explicitly configured, but
`HOST` must remain loopback for direct operation. The only non-loopback bind exception is an explicit container mode; the published host port remains loopback-bound and does not provide remote authentication.

## Inference dispatch

Chat requests are dispatched only when `DEVASSIST_INFERENCE_URL` is set to
an HTTP loopback endpoint (127.0.0.1, localhost, or ::1). The adapter uses a
60-second upper-bounded timeout, disables redirects and streaming, sends
`messages`, `max_tokens`, and `context`, and normalizes OpenAI-compatible
`choices[0].message.content` or plain `text`, `response`, or `message`
fields.

If the provider is absent, remote, malformed, or unavailable, the API returns
503/502 and does not fabricate a chat answer. No remote provider fallback is
implemented.

## Client contract

- Node routes: `/api/v1/chat`, `/api/v1/health`.
- Swift clients use the same versioned routes.
- Python client sends `messages`, `max_tokens`, `stream: false`, and
  `context`; it accepts the Node response's `response` field.
- The Python client uses the standard library only and does not retry.

## Build authority

The Xcode project is the canonical iOS application build and currently sets an
iOS 15.0 deployment target. The nested `swift package/package.swift` is an
AppleProductTypes application manifest with a target path local to its own
folder; that folder has no application Swift sources. It is not a usable root
SwiftPM package in this repository state. Do not run root-level `swift build` as
a substitute for the Xcode build. The Xcode build is the supported build path;
the nested manifest remains an unresolved cleanup item.

At the reviewed default-branch commit `b23e1e06690a02f689899344476cd23a80c7a80f`, the following workflows are configured for push and pull-request events on `main`:
- `.github/workflows/node.js.yml`
- `.github/workflows/python-package.yml`
- `.github/workflows/devassist420-runtime.yml`

Observed runs for that commit included Node.js CI #85, Python package #86, DevAssist420 Runtime Verification #46, and DevAssist420 iOS Simulator Build #87; each completed successfully. These results verify only the commands in those workflows. Other workflow files must be checked individually for their own triggers; do not assume they run automatically.

## Security status — NOT PRODUCTION AUTHENTICATED

The Python client can forward `SOVEREIGN_API_JWT`, but the current Node API
does not verify JWT signatures, issuer, audience, expiry, or claims. A bearer
header is not proof of authentication. The API is therefore restricted to
loopback by default. Production startup also requires `DEVASSIST_STATE_SECRET`;
no hardcoded persistent-state HMAC key is used. JWT-backed authorization remains
BLOCKED pending the
canonical issuer/verification-key configuration and a verified owner identity
contract. Do not expose this API on a non-loopback interface.

The inference adapter rejects non-loopback endpoints. Configure
`DEVASSIST_INFERENCE_URL` with the exact local inference endpoint before chat
requests can succeed. Without it, chat returns `INFERENCE_PROVIDER_NOT_CONFIGURED`.
The adapter does not implement
provider authentication; the local inference service must remain within the
device trust boundary. A successful inference request records
`network_accessed: true`, `external_network_accessed: false`, and
`network_scope: loopback`; an unconfigured provider records no attempted network access.

## Verification commands

```bash
npm ci --prefix backend
npm run test:runtime --prefix backend
npm test --prefix backend -- --runInBand
PYTHONPATH=backend/python python3 -m unittest discover -s backend/python/tests -v
xcodebuild -project DevAssist-iOS.xcodeproj -scheme DevAssist-iOS \
  -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

A successful file write or static inspection is not a build/test result.


## Shortcut route execution truth

The Shortcut route dispatches the `speak_response` capability through the configured loopback inference provider. Identity is taken only from the trusted upstream `req.sovereigntyIdentity` context; caller-supplied `actor_type`, `scope_match`, `confirmation`, and `override` fields are ignored. No such verified Gate/Keycloak identity middleware is currently mounted, so the route denies all requests with `OWNER_IDENTITY_UNVERIFIED`. Other capabilities (including command execution, memory mutation, and policy changes) remain unavailable even when an owner authorization override is present; no command or mutation executor is wired. The route does not synthesize a response from runtime metadata. If
`DEVASSIST_INFERENCE_URL` is absent or the provider fails, the route returns
an unavailable error and does not report execution as completed. Successful
provider responses are explicitly marked as loopback network access. No
ML-DSA signature is produced by this route: its verdict is marked
`unattested` with `signature_status: not_implemented` until a real signer and
verification path are integrated.


## Remaining production blockers found during source review

- **Owner identity:** no trusted Gate/Keycloak middleware currently mounts
  `req.sovereigntyIdentity`. Shortcut requests therefore fail closed with
  `OWNER_IDENTITY_UNVERIFIED`. Caller-provided actor, scope, confirmation, and
  override fields are not identity proof.
- **JWT:** the Python client can forward a bearer token, but the Node API does
  not verify its signature, issuer, audience, expiry, or claims.
- **Audit durability:** `recordEvidence` appends JSONL to a local file. It does
  not currently provide a cryptographic hash chain, signature, fsync durability,
  external anchor, or immutable storage. A successful append is not an
  cryptographically signed SCAR receipt. The current record is an unsigned local JSONL evidence event.
- **State integrity/confidentiality:** the Node state store writes JSON state
  without encryption. Its loader catches parse/read failures and silently
  returns defaults, which can conceal corruption and appear as data loss.
  HMAC-SHA256 memory tags provide integrity checks only; they are not encryption
  or owner identity authentication.
- **PQC:** the Shortcut/SafetyGovernor response now explicitly reports
  `algorithm: none` and `signature_status: not_implemented`; no ML-DSA
  signature is claimed.

These are explicit blockers, not passing controls. Do not expose the API beyond
loopback or treat this branch as production authenticated.
