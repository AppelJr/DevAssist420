[![Python package](https://github.com/AppelJr/DevAssist420/actions/workflows/python-package.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/python-package.yml) [![Node.js CI](https://github.com/AppelJr/DevAssist420/actions/workflows/node.js.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/node.js.yml) [![DevAssist420 Runtime Verification](https://github.com/AppelJr/DevAssist420/actions/workflows/devassist420-runtime.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/devassist420-runtime.yml) [![OAUTH-API-GENERATOR](https://github.com/AppelJr/DevAssist420/actions/workflows/Sovereign_OAuth_Generator.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/Sovereign_OAuth_Generator.yml)
## DevAssist420 - Professional iOS Development Assistant

Local-first iOS application with a Node.js API and a loopback-only inference adapter. Protected execution and state-mutation routes consume GateOne's signed ML-DSA-87 authorization receipts and fail closed when the existing GateOne verifier is unavailable. The API remains loopback-first and does not claim a JWT-authenticated remote session. See [Runtime Security Status](docs/RUNTIME_SECURITY_STATUS.md) for verifier configuration and remaining gaps.

## 🔒 Security Features

- **Keychain Integration**: Secure storage of API keys and OAuth tokens
- **Request Validation**: Chat and Shortcut routes apply bounded input validation
- **Local Transport Boundary**: the API binds to loopback by default; container binding requires an explicit flag and is not a substitute for remote authentication
- **Rate Limiting**: Backend API includes rate limiting protection
- **Memory Integrity Tags**: Memory entries use HMAC-SHA256 tags; the Node state store does not encrypt persisted JSON

## 🏗️ Architecture

### iOS App (Swift/SwiftUI)
- **MVVM Architecture**: Clean separation of concerns
- **Combine Framework**: Reactive programming for data flow
- **Secure Networking**: URLSession with proper error handling
- **Keychain Services**: Secure credential storage
- **Network Monitoring**: Real-time connectivity status

### Backend API (Node.js/Express)
- **Security Middleware**: Helmet, CORS, rate limiting
- **Input Validation**: python + nodelab -validator for request sanitization
- **Evidence Logging**: local BLAKE3-512 SCAR hash chain plus a separate SHA-256 ULPA accounting ledger; DevAssist local SCAR records are unsigned and not externally anchored
- **Error Handling**: Proper error responses and logging

## 📱 Features

- **Video Streaming**: AVKit integration with proper audio session management
- **Local Chat Interface**: Secure chat with local backend API
- **Real-time Status**: Network and API health monitoring
- **Settings Management**: Secure configuration and privacy controls
- **Privacy Scope**: Local-first runtime defaults; formal privacy/compliance audit is not complete

## 🚀 Getting Started

### Prerequisites
- Xcode 15.0+
- iOS 15.0+ (Xcode project deployment target)
- Node.js 24.0+

### iOS Setup
1. Open `DevAssist420-iOS.xcodeproj` in Xcode
2. Configure your development team in project settings
3. Update API endpoints in `Configuration.swift`
4. Build and run on device

### Run Steps
1. Install backend dependencies:
   ```bash
   cd backend
   npm install
   ```
2. Start the backend:
   ```bash
   cd backend
   npm start
   ```
3. Start the continuous security monitor in a third terminal:
   ```bash
   node backend/node/csm-monitor.js
   ```
4. Set `DEVASSIST420_API_BASE_URL` to the helper-discovered local URL, then open the iOS app in Xcode.

### Deployment
1. **iOS**: Use Xcode's archive and upload to App Store Connect
2. **Backend**: Run locally with Node.js or Docker using the helper-resolved host and port
3. **CSM**: Keep `node backend/node/csm-monitor.js` running while you work

## Cryptographic Integration Status

The inspected Node backend has a deliberately narrower cryptographic surface than the earlier README claimed.

**Present in the inspected Node runtime:**
- HMAC-SHA256 tags for memory entries and deletion confirmation, keyed by `DEVASSIST_STATE_SECRET`.
- SHA3-512 content fingerprints for local inference input/output evidence; the SCAR chain itself uses BLAKE3-512.
- Loopback HTTP transport for the configured inference provider.

**Not implemented in the inspected Node runtime:**
- JWT verification or trusted owner-identity middleware. The Shortcut route reads `req.sovereigntyIdentity`, but this repository path does not install middleware that establishes it; absent identity is denied.
- ML-DSA, SLH-DSA, Ed25519, or other asymmetric signing/attestation.
- ML-KEM or another post-quantum key exchange.
- BLAKE3 hashing, Argon2id key derivation, AEAD encryption, or encryption-at-rest for the Node state JSON.
- Independently verifiable, signed, durable SCAR anchoring or a remote transparency log.

The Shortcut route explicitly returns `verdict.action = "unattested"`, `algorithm = "none"`, and `signature_status = "not_implemented"`. HMAC-SHA256 is a keyed integrity tag; it is not a public-key signature, owner identity proof, or ML-DSA attestation. SHA3-512 digests are hashes, not signatures.

Do not treat a passing Node test workflow as evidence that any of the unimplemented cryptographic capabilities above are present.

## 🔐 Security Configuration

### API Keys
- Store API keys securely in iOS Keychain
- Never commit API keys to version control
- Use environment variables for backend configuration

### OAuth Tokens
- Implement proper OAuth 2.0 flow
- Store tokens securely in Keychain
- Implement token refresh logic

### Network Security
- The current Node API and local inference adapter use loopback HTTP
- TLS and certificate pinning are configured for this local-first API
- Do not expose the API on a non-loopback interface

## 📊 Monitoring & Analytics

### Logging
- Structured logging with SCAR (backend)
- os_log for iOS (Apple compliant)
- No sensitive data in logs

### Error Tracking
- Comprehensive error handling
- User-friendly error messages
- Detailed logging for debugging

## 🧪 Testing

### iOS Testing
```bash
xcodebuild test \
  -project DevAssist420-iOS.xcodeproj \
  -scheme DevAssist420 \
  -destination 'platform=iOS ,name=iPhone 17 Pro max'
```

### Backend Testing
```bash
cd backend
npm test
npm run security-audit
```

## 📋 Compliance and Verification Status

### App Store review
This repository does not establish an Apple App Store approval or formal compliance audit. A checklist or passing CI workflow is not an App Store approval.

### Runtime boundary
- The backend binds to loopback by default.
- The inference adapter accepts only HTTP loopback URLs and blocks remote provider URLs.
- Container binding is an explicit deployment option; it does not provide JWT authentication or trusted owner identity.
- The Node state store persists JSON without encryption at rest.
- Chat, Shortcut, memory mutations/authorized queries, model selection, and runtime configuration changes require a verified GateOne receipt bound to the exact Genesis v3 task digest, target, capability, scope, and request payload.
- DevAssist verifies GateOne ML-DSA-87 authorization receipts through GateOne's existing CLI verifier. DevAssist's own SCAR chain remains unsigned; ML-DSA SCAR signing and external anchoring are not implemented.

### CI evidence
The Node.js CI and runtime verification workflows have completed successfully on the inspected default-branch commit. Those runs verify the commands and tests defined in those workflows only. They do not certify App Store compliance, cryptographic attestation, remote authentication, or production deployment.

## 🔄 Local Verification

- Security scanning
- Automated testing
- Build verification
- Continuous security monitoring

## 📄 License

This project is licensed under the **SOVEREIGNTY LICENSE 2.2.2** — see `LICENSES/SOVEREIGNTY-LICENSE-2.2.2.md` for the full text. Commercial exploitation requires a completed Commercial Royalty Schedule (Schedule A). The MIT License no longer applies.

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## 📞 Support

For support and questions:
- Create an issue in this repository
- Contact: open an issue in this repository

---

**Note**: This application keeps runtime behavior local first and collaborates with external AI vendors.


## Device SCAR Evidence Update — 2026-12-15

A December 2026 iSH recovery session recorded a device-side Ed25519 evidence chain. The captured terminal evidence includes successful OpenSSH verification of the `scar-event.json` signature for signer `Derek` under namespace `scar`, plus a tamper test that rejected a modified event. The event and attribution receipt signatures were reported verified in the recovery session. The owner reports that final-seal signature verification was also executed earlier in shell history; the supplied final-seal excerpt captures the SHA3-512 digests and final status output, but not the verifier's `Good "scar" signature` line itself.

Final-seal manifest SHA3-512:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

Final-seal signature-file SHA3-512:

```text
cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902
```

The recovery dump reports `operations.jsonl` as 21 valid JSON records, including the owner-requested shell-recovery event. These device-side signatures and digests establish evidence for the named artifacts only. They do **not** by themselves prove that this repository's runtime emits signed SCAR records, that a remote/Merkle anchor exists, or that the separate recovery delivery archive was completed. Preserve those distinctions in repository-specific implementation and release claims. The device recovery record also reports `commands.history` absent at its configured path and `scarlog.sh` not persisted; those remain open recovery-tooling items.


## Provider-Machine Accountability — 2026-12-22

AI-assistant-initiated project operations MUST be attributed to this distinct machine principal:

```text
principal_type: provider-machine
principal_id: provider-machine:openai/chatgpt
display_label: Provider Machine
human_owner: Derek (owner authority; not the machine signer)
github_actor: AppelJr
```

This label identifies the acting provider/runtime role. It does not claim that the assistant is a human owner, GitHub account, repository owner, or holder of the owner's private key.

Identity, authorization, and provenance MUST remain separate:
- **Identity:** executing principal `provider-machine:openai/chatgpt`.
- **Authorization:** owner-approved task decision, policy version, capability, scope, expiry, and revocation state.
- **Provenance:** provider, exact model identifier when available, runtime/session identifier, tool/action name, repository, branch, base/head commit, and evidence references.

Coordinator assignment is not authorization. Missing, expired, revoked, out-of-scope, or unverifiable authorization MUST fail closed.

Every state-changing provider-machine operation MUST emit a durable append-only receipt with principal ID, provider/model, action, target, repository/branch/commit, authorization reference, provenance reference, UTC timestamp, result, and cryptographic metadata only when actually computed and independently verified. Receipts MUST NOT contain prompts, completions, credentials, private keys, or private-vault content. ULPA invocation accounting remains separate and uses opaque references.

### Provider-machine signing-key status

The provider-machine principal is assigned the **role label** above. Its cryptographic key is **NOT_PROVISIONED** in this repository/runtime.

- The Human Owner's Ed25519 key remains owner-controlled and MUST NOT be copied, impersonated, or relabeled as a provider-machine key.
- A separate provider-machine keypair MUST be generated in the authorized runtime or HSM/enclave; the private key MUST never be committed to Git or placed in documentation.
- Register the public key, fingerprint, key ID, algorithm, validity interval, revocation reference, and verifier policy before marking any receipt cryptographically signed.
- Until provisioning and independent verification complete, receipts remain **UNSIGNED / UNPROVEN**, not sealed SCAR evidence.

### Owner-supplied device seal evidence

The owner supplied a December 22, 2026 terminal transcript reporting SHA3-512 hashing and successful OpenSSH Ed25519 verification for the artifact (`file` namespace), detached SCAR receipt (`scar` namespace), and final seal manifest (`scar` namespace). The reported final manifest digest is:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

The transcript reports signer `Derek` and fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0`. This evidence authenticates only the named owner artifacts. It is not the provider-machine key, does not sign GitHub commits, and does not prove that this Node runtime emits signed SCAR records.

### Verification boundary

This documentation does not claim runtime instrumentation, provider-machine key provisioning, signed action receipts, ML-DSA attestation, or independent SCAR anchoring are implemented. Those capabilities remain **NOT_IMPLEMENTED / NOT_PROVISIONED** until source changes, runtime tests, and independent signature verification establish them.
