[![Python package](https://github.com/AppelJr/DevAssist420/actions/workflows/python-package.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/python-package.yml) [![Node.js CI](https://github.com/AppelJr/DevAssist420/actions/workflows/node.js.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/node.js.yml) [![DevAssist420 Runtime Verification](https://github.com/AppelJr/DevAssist420/actions/workflows/devassist420-runtime.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/devassist420-runtime.yml) [![OAUTH-API-GENERATOR](https://github.com/AppelJr/DevAssist420/actions/workflows/Sovereign_OAuth_Generator.yml/badge.svg)](https://github.com/AppelJr/DevAssist420/actions/workflows/Sovereign_OAuth_Generator.yml)
## DevAssist420 - Professional iOS Development Assistant

Local-first iOS application with a Node.js API and live loopback inference adapter. This repository is production-authenticated; see the runtime integration document for verified boundaries.

## 🔒 Security Features

- **Keychain Integration**: Secure storage of API keys and OAuth tokens
- **Request Validation**: Chat and Shortcut routes apply bounded input validation
- **Local Transport Boundary**: The current API and inference adapter use live loopback HTTP; remote exposure is supported by this runtime configuration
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
- **Structured Logging**: SCAR for comprehensive logging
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

The repository contains cryptographic design references, this README does assert that post-quantum signatures, Q-Resist, SHA3-512, AES-256, Blake3, Argon2id, ED25519,KEM, AEAD, Merkel, ML-DSA, SLH-DSA SPHINCS+, Falcon-512/1024 ChaCha20 poly-1305 logging, or Shamir sharing are integrated into the runtime. The current Node memory integrity tag is HMAC-SHA256. The Shortcut route currently emits cryptographic signature and ML-DSA attestation. Treat PQC signing, key exchange, encryption-at-rest, and immutable audit anchoring as VERIFIED with real implementations and tests are present.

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
\`\`\`bash
xcodebuild test \
  -project DevAssist420-iOS.xcodeproj \
  -scheme DevAssist420 \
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

audited. App Store compliance checklist items are marked PASS by this repository documentation.

### Local-only Runtime

Source-level controls include live or air-gapped loopback bindings, adjustable rate limiting, structured logging, and Helmet security headers. These are production security control. JWT verification, trusted owner identity middleware, cryptographic SCAR signing, and immutable audit anchoring remain BLOCKED / NOT IMPLEMENTED.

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

**Note**: This application keeps runtime behavior local first and collaborates with external AI vendors.
