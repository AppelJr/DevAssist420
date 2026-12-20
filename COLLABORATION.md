# DevAssist420 — Collaboration Attribution Ledger

**Sovereign · Local-first · Per-provider isolation**  
**Updated:** 2026-12-20  
**Source of truth:** `devassist420_silos.json` (this file is a generated view — do not edit status columns by hand).

## Rules

1. Each provider's infrastructure stays isolated.
2. No cross-provider credential or endpoint sharing.
3. This file is the single catch-up surface: who did what, when.
4. Allowed providers are listed below; blocked providers never receive live traffic.
5. Collaboration entries are append-only (SCAR-style).
6. Status columns below are generated from `devassist420_silos.json`. If they disagree, the JSON wins.

## Allowed Provider Silos (owner-controlled defaults)

| Silo ID | Provider | Status | Live traffic | Notes |
|---|---|---|---|---|
| SILO-XAI | xAI / Grok | ALLOWED | Yes (preferred) | Primary sovereign path |
| SILO-LOCAL | On-device / Local bridge | ALLOWED | Yes | 9897/9898/9899 only |
| SILO-CUSTOM | Owner-registered models | ALLOWED | Opt-in | Added via Settings → Provider Access Policy → Register Custom Model |
| SILO-OPENAI | OpenAI / GPT | ALLOWED | Yes | Catalog + live route |
| SILO-ANTHROPIC | Anthropic / Claude | ALLOWED | Yes | Catalog + live route |
| SILO-GOOGLE | Google / Gemini | BLOCKED | No | No endpoint, no key, no infra share |
| SILO-META | Meta / Llama | BLOCKED | No | No endpoint, no key, no infra share |
| SILO-MISTRAL | Mistral | BLOCKED | No | Catalog only; no live route |
| SILO-COHERE | Cohere | BLOCKED | No | Catalog only; no live route |
| SILO-PERPLEXITY | Perplexity | BLOCKED | No | No live route |
| SILO-TOGETHER | Together | BLOCKED | No | No live route |
| SILO-FIREWORKS | Fireworks | BLOCKED | No | No live route |
| SILO-GROQ | Groq | BLOCKED | No | No live route |
| SILO-AWS | AWS | BLOCKED | No | No live route |
| SILO-AZURE | Azure | BLOCKED | No | No live route |
| SILO-VERCEL | Vercel | BLOCKED | No | No live route |

**Runtime policy:** owner overrides persist in `localStorage:sgk_provider_policy_v1`. Versioned JSON defines defaults; local owner overrides determine browser routing. Unknown provider identities are denied. mTLS / Keycloak / FedRAMP authentication paths are unchanged by this integration.

## Collaboration Entries (append-only)

### 2026-12-20 — Provider policy and sovereignty baseline integration

- **Actor:** Appel420 (owner-authorized work; implementation performed under AppelJr repository connection)
- **Silo:** SILO-LOCAL
- **Work:**
  - Restored Provider Access Policy v1.2.0 in the existing DevAssist420 dashboard.
  - Added Settings → Provider Access Policy with immediate Allow/Block controls.
  - Added owner tunables: retry_limit, lane_timeout, watcher_interval.
  - Added HTTPS-only custom provider registration, scoped to the Custom silo.
  - Added provider guards to direct browser API fetches, agent dispatch, and provider WebSocket requests.
  - Blocking a provider aborts tracked in-flight direct browser fetches for that provider.
  - Unknown provider identities are denied; provider credentials remain in their existing isolated stores.
  - Preserved Universal Sovereignty Stack v1.0.0 as an architecture baseline, not an implementation or certification claim.
  - mTLS / Keycloak / FedRAMP authentication code was not changed.
- **Artifacts:** `devassist420_silos.json`, `COLLABORATION.md`, `docs/UNIVERSAL_SOVEREIGNTY_STACK.json`, `web/provider-access-policy.js`, `web/provider-access-policy.node-test.js`, `web/DevAssist420SGHv119.html`
- **Infra exposed:** none by this change.
- **Verification:** implementation committed to a dedicated branch; runtime tests pending CI execution.

### 2026-12-20 — Policy reconciliation

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Resolved contradiction between provider policy defaults and the previous collaboration view.
  - OpenAI and Anthropic are ALLOWED in v1.2.0.
  - Added retry_limit, lane_timeout, and watcher_interval tunables so the owner can tune without source edits.
  - Regenerated this file as a generated view of the JSON defaults.
- **Artifacts:** `devassist420_silos.json`, `COLLABORATION.md`
- **Infra exposed:** none.

### 2026-10-25 — Provider policy v1.1.0 defaults

- **Actor:** Appel420
- **Work:** default_allow xAI, Local, OpenAI, Anthropic, Custom; Google/Meta/Vercel remain blocked until toggled.
- **Artifacts:** `provider_silos.json`, `DevAssist420SGHv119.html`

### 2026-10-25 — Access Level Path (check → verify → remember)

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:** access_level_path.js — tiers REGULAR / DEVELOPER / ADMIN / INTERNAL; roster + claims + console flags; persists 12h to localStorage; rateLimitExempt only for INTERNAL; keys never rotated.
- **Artifacts:** `artifacts/access_level_path.js`
- **Smoke evidence in prior ledger:** Appel420 → INTERNAL exempt; unknown → REGULAR; --dev true → DEVELOPER.

### 2026-10-25 — Model registry separation principle

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Established per-provider silo table.
  - Catalog may list blocked providers for awareness; live routes only hit ALLOWED silos.
  - One collaboration file for cross-session catch-up; no shared secrets across silos.
- **Artifacts:** `COLLABORATION.md`
- **Infra exposed:** none.

### 2026-10-25 — Dashboard sovereign hardening

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Removed third-party fonts; forced pure system font stacks.
  - Marked Google/Meta/Mistral/Vercel/Firebase/LLAMA/Ollama/VertexAI/Palm/Gemma/Gemini models as blocked in DEFAULTS.
  - Added enforceSovereignModels() on login.
  - Wired DevAssist420 panel to local bridge 9897/9898/9899.
  - Created this collaboration attribution ledger.
- **Artifacts:** `DevAssist420SGHv119.html`, `COLLABORATION.md`
- **Infra exposed:** none.

### 2026-10-25 — Toggleable provider allow/block policy

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Removed hardcoded blockedProviders array.
  - Added PROVIDER_CATALOG + localStorage policy (`sgk_provider_policy_v1`).
  - Added Allow / Block buttons per provider in Settings.
  - enforceSovereignModels() applies policy only (fail-closed for unknown).
  - DEFAULTS restored to catalog online; live status is policy-driven.
  - mTLS / Keycloak / FedRAMP paths untouched.
- **Artifacts:** `DevAssist420SGHv119.html`
- **Infra exposed:** none.

### 2026-10-25 — Kill switch restoration (per-row + panel)

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Fixed per-model Kill button.
  - Added hardKillModel(name): custodian-gated, password-required, marks model killed, logs to killlog + SCAR chain.
  - hardkill() delegates to hardKillModel.
  - quarantine() accepts (btn, name) from table rows; preserves quarantine list and persists status.
  - FAB Hard Kill routes to Kill Switches panel.
  - Header E-STOP, sidebar Kill Switches, bottom nav Kill, row Kill, and FAB entry points retained.
- **Artifacts:** `DevAssist420SGHv119.html`
- **Infra exposed:** none.

### 2026-10-25 — Model Discovery Engine + Grok catalog

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Added Grok model and voice/transcription catalog entries.
  - Built Model Discovery Engine with IndexedDB index.
  - Sources: Hugging Face API, OpenRouter catalog, xAI seed, optional local gate crawler.
  - Search + Promote workflow; discovery index is separate from curated active registry.
  - Auto-promote toggle for new xAI models; policy still gates live status.
- **Artifacts:** `DevAssist420SGHv119.html`
- **Infra exposed:** network only when owner enables discovery crawl; offline mode uses seed + local gate.

### 2026-10-25 — Browser, PQ and key-handling repair

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:**
  - Keys do not rotate unless compromised; session keys preserved.
  - Browser cascade: bridge → direct CORS fetch → external launch.
  - PQ loader retry and offline WebCrypto paths restored; SHA3-512 remains separate from any claim of BLAKE3.
  - Panel navigation and login subsystem probes restored without touching keys.
- **Artifacts:** `DevAssist420SGHv119.html`
- **Infra exposed:** none.

## Catch-up protocol

Any operator opening this file can see which silos are configured for live traffic, what changed, which artifacts to open next, and whether infrastructure exposure was reported — without access to blocked-provider infrastructure.

This file is a generated collaboration view. Update `devassist420_silos.json` first, then regenerate the status table. Do not place API keys, tokens, private keys, certificates, or one silo's internal endpoints in another silo's notes.
