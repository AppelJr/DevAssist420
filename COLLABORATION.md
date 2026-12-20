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

## Allowed Provider Silos (owner-controlled)

| Silo ID | Provider | Default status | Live traffic |
|---|---|---:|---|
| SILO-XAI | xAI / Grok | ALLOWED | Yes (preferred) |
| SILO-LOCAL | On-device / Local bridge | ALLOWED | Yes (9897/9898/9899 only) |
| SILO-CUSTOM | Owner-registered models | ALLOWED | Opt-in |
| SILO-OPENAI | OpenAI / GPT | ALLOWED | Yes |
| SILO-ANTHROPIC | Anthropic / Claude | ALLOWED | Yes |
| SILO-GOOGLE | Google / Gemini | BLOCKED | No |
| SILO-META | Meta / Llama | BLOCKED | No |
| SILO-MISTRAL | Mistral | BLOCKED | No |
| SILO-COHERE | Cohere | BLOCKED | No |
| SILO-PERPLEXITY | Perplexity | BLOCKED | No |
| SILO-TOGETHER | Together | BLOCKED | No |
| SILO-FIREWORKS | Fireworks | BLOCKED | No |
| SILO-GROQ | Groq | BLOCKED | No |
| SILO-AWS | AWS | BLOCKED | No |
| SILO-AZURE | Azure | BLOCKED | No |
| SILO-VERCEL | Vercel | BLOCKED | No |

Runtime overrides are stored in `localStorage:sgk_provider_policy_v1`. The JSON file defines defaults; the owner-controlled local override determines the current browser decision. Unknown provider identifiers are denied.

## Collaboration Entries (append-only)

### 2026-12-20 — Provider policy and sovereignty baseline integration

- **Actor:** Appel420 (owner-authorized work; implementation performed under AppelJr repository connection)
- **Silo:** SILO-LOCAL
- **Work:**
  - Restored Provider Access Policy v1.2.0 as the default policy baseline.
  - Added owner-controlled Allow/Block state and tunables to the existing Settings surface.
  - Preserved provider isolation and fail-closed handling for unknown provider identities.
  - Added the Universal Sovereignty Stack v1.0.0 as an architecture baseline, not an implementation or certification claim.
  - Preserved the existing mTLS / Keycloak / FedRAMP authentication paths without changing their implementation.
- **Artifacts:** `devassist420_silos.json`, `COLLABORATION.md`, `docs/UNIVERSAL_SOVEREIGNTY_STACK.json`, `web/provider-access-policy.js`, `web/DevAssist420SGHv119.html`
- **Infra exposed:** none by this change.

### 2026-12-20 — Policy reconciliation

- **Actor:** Appel420 (owner)
- **Silo:** SILO-LOCAL
- **Work:** Resolved the previous OpenAI/Anthropic status contradiction; both are ALLOWED in v1.2.0. Added retry_limit, lane_timeout, and watcher_interval tunables. Regenerated this view from the provider policy JSON.
- **Artifacts:** `devassist420_silos.json`, `COLLABORATION.md`
- **Infra exposed:** none.

## Catch-up protocol

Operators can recover the live silo defaults, latest collaboration changes, artifacts, and infrastructure exposure from this file without access to blocked provider infrastructure. Runtime owner overrides remain device-local and are not silently exported.
