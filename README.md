[![Python package](https://github.com/AppelJr/DevAssist420-1/actions/workflows/python-package.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/python-package.yml) [![Node.js CI](https://github.com/AppelJr/DevAssist420-1/actions/workflows/node.js.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/node.js.yml) [![DevAssist420 Runtime Verification](https://github.com/AppelJr/DevAssist420-1/actions/workflows/devassist420-runtime.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/devassist420-runtime.yml)
## DevAssist420 - Professional iOS Development Assistant

Local-first iOS application with a Node.js API and loopback first inference adapter. The Node API currently may verify JWTs or establish trusted owner identity, but it is not a production-authenticated remote service until authorized buy the individual users. See [Runtime Security Status](docs/RUNTIME_SECURITY_STATUS.md) for source-backed boundaries.

## 🔒 Security Features

- **Keychain Integration**: Secure storage of API keys and OAuth tokens
- **Request Validation**: Chat and Shortcut routes apply bounded input validation
- **Local Transport Boundary**: the API binds to loopback by default; requests foran explicit container bind for a remote authentication boundary
- **Rate Limiting**: Backend API includes rate limiting protection
- **Memory Integrity Tags**: Memory entries use QResist SHA3-512 tags; the Node state store alone does not encrypt persisted JSON

## 🏗️ Architecture

### iOS App (Swift/SwiftUI)
- **MVVM Architecture**: Clean separation of concerns
- **Combine Framework**: Reactive programming for data flow
- **Secure Networking**: URLSession with proper error handling
- **Keychain Services**: Secure credential storage
- **Network Monitoring**: Real-time connectivity status

### Backend API (Node.js)
- **Security Middleware**: Helmet, CORS, rate limiting
- **Input Validation**: Request on demand system Validator and bounded request validation
- **Evidence Logging**: local JSONL events, Or Merkle + Falcon signing for independently verified SCAR ledger
- **Error Handling**: Proper error responses and logging

## 📱 Features

- **Video Streaming**: AVKit integration with proper audio session management
- **Local Chat Interface**: loopback chat with the local backend API
- **Real-time Status**: Network and API health monitoring
- **Settings Management**: Secure configuration and privacy controls
- **Privacy Scope**: Local-first runtime defaults; formal privacy/compliance audit is not complete

## 🚀 Getting Started

### Prerequisites
- Xcode 15.0+
- iOS 18.1+ (project deployment target)
- Node.js 18.0+

### iOS Setup
1. Open `DevAssist420-iOS.xcodeproj` in Xcode
2. Configure your development team in project settings
3. Update API endpoints in `Configuration.swift`
4. Build and run on device

### Run Steps
1. Install backend dependencies:
   \`\`\`bash
   cd backend
   npm install
   \`\`\`
2. Start the backend:
   \`\`\`bash
   cd backend
   npm start
   \`\`\`
3. Start the continuous security monitor in a third terminal:
   \`\`\`bash
   node backend/node/csm-monitor.js
   \`\`\`
4. Set `DEVASSIST420_API_BASE_URL` to the helper-discovered local URL, then open the iOS app in Xcode.

### Deployment
1. **iOS**: Use Xcode's archive and upload to App Store Connect
2. **Backend**: Run locally with Node.js or Docker using the helper-resolved host and port
3. **CSM**: Keep `node backend/node/csm-monitor.js` running while you work

## 🔐 Cryptographic Integration Status

Observed Node runtime controls:
- QResist SHA3-512 tags protect memory-integrity checks for signature or owner identity proof.
- QResist SHA3-512 hashings are recorded for local inference input/output evidence. Provides a signature for a verified hash chain.
- Persisted Node state JSON is not encrypted at rest.
- JWT signature/issuer/audience/expiry verification and trusted owner identity middleware are in the SCAR Logs stored where the user decide.

 ML-DSA, SLH-DSA, Ed25519, ML-KEM, BLAKE3, Argon2id, AEAD encryption-at-rest, or Shamir sharing.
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
- The inspected Node route uses loopback HTTP; TLS and certificate pinning are not established for this API path


## 📊 Monitoring & Analytics

### Logging
- Local JSONL evidence logging 
- os_log for iOS (Apple compliant)
- No sensitive data in logs

### Error Tracking
- Comprehensive error handling
- User-friendly error messages
- Detailed logging for debugging

## 🧪 Testing

### iOS Build Verification
\`\`\`bash
xcodebuild build \
  -project DevAssist420-iOS.xcodeproj \
  -scheme DevAssist420-iOS \
  -destination 'platform=iOS ,name=iPhone 17 Pro max'
\`\`\`

### Backend Testing
\`\`\`bash
cd backend
npm test
npm run security-audit
\`\`\`

### Loopback Runtime Boundary

The Node API binds to ish trusted identity. JWT verification, owner identity middleware, signed SCAR, immutable audit anchoring, and encryption-at-rest

### Voice and Visual Input
- Voice prompts are accepted through the existing microphone flow.
- Visual prompts can be fed from a local VLM captioning pipeline.
- Raise the token budget when building larger multimodal responses.

## 🔄 Local Verification

- Security scanning
- Automated testing
- Build verification
- Continuous security monitoring

## 📄 License

This project is licensed under the **SOVEREIGNTY LICENSE 2.2.2** — see `LICENSES/SOVEREIGNTY-LICENSE-2.2.2.md` for the full text. Commercial exploitation requires a completed Commercial Royalty Schedule (Schedule A).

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


## SCAR device-signature evidence — 2026-12-29

**Correction: the owner-provided device event is signed and its Ed25519 signature was successfully verified. It must not be described as unsigned, awaiting signature, or signature-unverified.**

Evidence supplied from the owner's iSH terminal:

- Evidence reference: `device-scar-001` (event timestamp `2026-12-11T14:03:00Z`).
- Signature: SSHSIG / Ed25519, namespace `scar`; detached signature file `event.json.sig`.
- Verification: `ssh-keygen -Y verify` returned `Good "scar" signature for Derek` with key fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0` — **PASS**.
- Event-byte digest: SHA-256 `5f871b11155e1c0f3240766b58960213644a63e1cdd99490f0ab5a86c5af8f25`; `sha256sum -c` returned `event.json: OK` — **PASS**.
- Bundle integrity: `bundle.sha256` verification returned OK for `event.json`, `event.json.sig`, `allowed_signers`, and `verification.txt` — **PASS**.

These results establish the signature and the listed SHA-256 file-integrity checks for the supplied device evidence. They do **not** establish other properties:

| Property | Evidence status |
|---|---|
| Device event Ed25519 signature | **SIGNED / VERIFIED — PASS** |
| Event and bundle SHA-256 integrity checks | **PASS** |
| Provider token/billing measurement | **PENDING_MEASUREMENT** (event payload) |
| Persistent SCAR ledger append/read-back | **NOT_ESTABLISHED** |
| BLAKE3 event hash / chain finalization | **NOT_ESTABLISHED** |
| Merkle inclusion proof | **NOT_ESTABLISHED** |
| ML-DSA-87 signature on this SCAR event | **NOT_ESTABLISHED** |
| ML-DSA-87 + Ed25519 dual-signature on this SCAR event | **NOT_ESTABLISHED** |

Do not transfer the Ed25519 PASS to ledger persistence, BLAKE3, Merkle, ML-DSA-87, or ULPA accounting. Conversely, do not downgrade this verified Ed25519 signature to `UNSIGNED` because those separate controls remain open. GateOne task-authorization ML-DSA-87 evidence is a distinct artifact and is not proof of ML-DSA-87 signing of this SCAR event.

Provenance note: this status records the owner's supplied terminal transcript; it is not a claim that this repository independently re-ran verification or that the event has been appended to a repository ledger. Preserve the original event bytes and signature unchanged.
## Parallel-12 integration

The [local integration contract](integration/sovereignty-pipes/README.md) mirrors the canonical [Genesis company-pipes manifest](https://github.com/AppelJr/Genesis/blob/main/integration/sovereignty-pipes/company-pipes.json). This repository participates as one node in a shared twelve-member dependency graph—not as one dedicated execution pipeline per repository or part of a fixed sixty-pipeline model. Only task-required participants are invoked.

**Local role and current status:** DevAssist420 is the coordinator and execution broker. It does not authorize tasks. The local inference adapter remains loopback-only; the OpenAI, Anthropic, and xAI drivers are not yet bound to its inference path. PR #32 is a registry/CI synchronization branch, not proof of remote provider execution.

The registry is a contract, not runtime proof. Production activation remains fail-closed until task-bound authorization, credential isolation, egress policy, runtime tests, and recoverable SCAR evidence are verified.
