# Security Policy

## Supported Versions

Security fixes are applied to the current development line and the latest published release. Older versions are not considered supported unless a release note explicitly says otherwise.

## Reporting a Vulnerability

Do not publish exploit details, credentials, private keys, or proof-of-concept payloads in a public issue or pull request.

If GitHub private vulnerability reporting is enabled for this repository, submit a report through the repository's **Security → Advisories → Report a vulnerability** flow. Otherwise, contact the repository owner through an established private channel. Include the affected commit or release, impact, prerequisites, and a minimal reproduction that does not expose real secrets or user data.

## Automated Security Gates

The repository CI enforces the following checks:

- GitHub Actions are pinned to full 40-character commit SHAs.
- Dependency Review rejects pull-request dependency changes rated HIGH or CRITICAL.
- The backend Node.js lockfile is checked with `npm audit --audit-level=high`.
- Python environments are checked with `pip-audit`.
- Trivy scans the repository for HIGH and CRITICAL OS and library vulnerabilities.
- Backend Node.js tests, lint, and syntax checks run against the lockfile.
- Python lint and tests run against the declared backend Python dependency manifests.
- CodeQL Advanced analyzes Actions, JavaScript/TypeScript, Python, and Swift and must complete SARIF upload.

CI may apply non-breaking npm advisory fixes to a same-repository pull-request branch. It does not use `npm audit fix --force`, does not push dependency changes to `main`, and does not treat remaining MODERATE findings as cleared. Installed `node_modules` directories are generated artifacts: they are ignored and must not be committed; lockfiles are the dependency source of truth.
