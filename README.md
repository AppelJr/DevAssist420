[![Python package](https://github.com/AppelJr/DevAssist420-1/actions/workflows/python-package.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/python-package.yml) [![Node.js CI](https://github.com/AppelJr/DevAssist420-1/actions/workflows/node.js.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/node.js.yml) [![DevAssist420 Runtime Verification](https://github.com/AppelJr/DevAssist420-1/actions/workflows/devassist420-runtime.yml/badge.svg)](https://github.com/AppelJr/DevAssist420-1/actions/workflows/devassist420-runtime.yml)
## DevAssist420 - Professional iOS Development Assistant

Local-first iOS application with a Node.js API and loopback inference adapter. The Node API does not currently verify JWTs or establish trusted owner identity, so it is not a production-authenticated remote service. See [Runtime Security Status](docs/RUNTIME_SECURITY_STATUS.md) for source-backed boundaries.

## 🔒 Security Features

- **Keychain Integration**: Secure storage of API keys and OAuth tokens
- **Request Validation**: Chat and Shortcut routes apply bounded input validation
- **Local Transport Boundary**: the API binds to loopback by default; an explicit container bind is not a remote authentication boundary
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
- **Input Validation**: Express Validator and bounded request validation
- **Evidence Logging**: local JSONL events; these are unsigned and are not an independently verified SCAR ledger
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

The current Node Shortcut route does **not** produce a cryptographic signature or ML-DSA attestation. It emits `algorithm: "none"` and `signature_status: "not_implemented"`.

Observed Node runtime controls:
- HMAC-SHA256 tags protect memory-integrity checks. HMAC is not an asymmetric signature or owner identity proof.
- SHA3-512 digests are recorded for local inference input/output evidence. A digest is not a signature or a verified hash chain.
- Authorization evidence is appended as local JSONL and explicitly labeled `UNSIGNED_LOCAL_JSONL`; the identifier is an evidence-event ID, not a signed SCAR receipt.
- Persisted Node state JSON is not encrypted at rest.
- JWT signature/issuer/audience/expiry verification and trusted owner identity middleware are not mounted in the Node API.

The inspected Node route does not establish ML-DSA, SLH-DSA, Ed25519, ML-KEM, BLAKE3, Argon2id, AEAD encryption-at-rest, or Shamir sharing. Design references and algorithm names are not implementation evidence. Do not treat a passing test workflow as proof of these capabilities.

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
- Do not expose the API on a non-loopback interface

## 📊 Monitoring & Analytics

### Logging
- Local JSONL evidence logging (unsigned; not a verified SCAR chain)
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

## 📋 Compliance and Verification Status

### Apple App Store Guidelines

No App Store approval or formal App Store compliance audit is established by this repository. A passing CI workflow is not an App Store approval.

### Loopback Runtime Boundary

The Node API binds to loopback by default. Container binding is explicit and is not a remote authentication mechanism. Rate limiting, Helmet headers, and input validation are present, but they do not establish trusted identity. JWT verification, owner identity middleware, signed SCAR, immutable audit anchoring, and encryption-at-rest are not implemented in the inspected Node path.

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

**Runtime note**: the inspected Node inference path is loopback-only. External AI vendor integration is not established by this runtime.
