# skill-sync-orchestrator.md

**Version:** 1.1.0  
**Runtime:** local-grok (preferred)  
**Modality:** voice | text  
**Event class:** skill-sync  
**Path:** `/home/workdir/.grok/skills/skill-sync-orchestrator/`

Voice or text triggered skill router for **local Grok**. Activates and synchronizes relevant skills for the user task. Maps tasks to skill fields and runs a helper route before full activation. Prefers on-device local Grok over cloud when `intelligent-routing` allows.

---

## Local Grok runtime

- Prefer **on-device / local Grok** for skill matching, helper route, and execution when the task is not agentic-heavy.
- Call `intelligent-routing` for model-tier advice (`local/light` vs `full`). Default bias is local Grok unless complexity is `coding_build` or `agentic_heavy`.
- Do not send skill catalog, sync fields, or SCAR payloads to external cloud routers.
- Voice path stays on-device when possible (`voice-chat-routing`, `sovereign-audio-piper`, local ASR if configured).
- If local Grok cannot load a skill body, degrade gracefully and state which skill stayed on standby.

---

## Triggers

- activate all skills / sync skills / orchestrate skills
- which skill should handle this
- skill helper / helper route
- multi-skill task / coordinate skills
- voice or text requests that span domains (memory + docs + PQC, CI + GitHub, audio + media)

Also activate implicitly when the task clearly requires two or more skills from the catalog.

---

## Do not

- Load every skill body on every turn (token waste).
- Invent skills not in the catalog.
- Bypass zero-tolerance, red-alert, or kill-signal constraints.
- Treat `intelligent-routing` as skill selection — that skill picks local vs full model; this skill picks **which skills**.

---

## Helper route (always first)

Run on local Grok before full activation:

1. **Parse task** — one sentence intent + modality (`voice` | `text`).
2. **Tier check** — `intelligent-routing` heuristics; prefer local Grok when suggested action is `local`.
3. **Match domains** — map intent to catalog domains.
4. **Select skills** — primary + supporting (max 5 unless activate-all).
5. **Sync fields** — hydrate required shared fields (see below).
6. **Announce plan** — skills, runtime (`local-grok` | `full`), and why.
7. **Execute** — load each selected skill `SKILL.md` on local Grok and follow it.
8. **Audit** — if `scar-log` is available, record `event_class: skill-sync` with skill names, runtime, and task summary.

On voice, keep the announce step short (under ~15 seconds of speech equivalent).

### Announce shape

```
Skill sync
- Intent: ...
- Modality: voice|text
- Runtime: local-grok | full
- Skills: primary, support1, support2
- Fields synced: identity, memory, ...
- Standby: (if activate-all)
```

---

## Sync fields (shared prerequisites)

Synchronize only what the selected skill set requires:

| Field | When required | Source skill / action |
|-------|----------------|------------------------|
| Identity / login context | Personalized or role-gated work | `user-login-id-read-learn` |
| Memory / prior decisions | Continue, recall, hydrate | `sovereign-memory-retrieval` or `sovereign-memory-hydration` |
| Audit trail | Compliance, seal, legal, red-team | `scar-log` |
| Tokens / credentials | API, remote, rotation | `api-token-rotation-handoff-hydration-refresh` or `self-token-manager` |
| Zero-tolerance check | Code generation or repo write | `zero-tolerance` |
| Red-alert providers | Google / Meta / React / Vercel deps | `sovereign-red-alert` |
| Kill / panic path | Panic, deception, deadman | `kill-signal` (**absolute priority**) |

If a required field cannot be synced, continue in degraded mode and state what is missing.

---

## Activate-all mode

When the user explicitly says activate all skills (or equivalent):

1. Still run the helper route.
2. Arm catalog domains relevant to the **current message** first.
3. Pre-sync identity, memory, audit, zero-tolerance, red-alert.
4. Keep non-relevant heavy skills at metadata-only until a follow-up needs them.
5. Report which domains are armed vs standby.

Never paste every `SKILL.md` body into context in one turn.

---

## Skill catalog (domain → keywords → skills)

Runtime default: **local-grok**. Escalate to full only when intelligent-routing returns `coding_build` or `agentic_heavy`.  
Explicit skill names in the user message always win over keywords.

### voice-media
**Keywords:** voice, speech, tts, piper, narration, voiceover, ffmpeg, video, audio, mic, stream, coaching, transcript, asr  

**Skills:**
- voice-chat-routing
- voice-chat-skill-connectors
- voice-companion-skill-connector
- media-voice-generator
- sovereign-audio-piper
- in-chat-media-generator
- ffmpeg

### memory-persistence
**Keywords:** remember, hydrate, recall, memory, brain, persist, recover chat, history, audit file local  

**Skills:**
- sovereign-persistent-brain
- sovereign-memory-hydration
- sovereign-memory-retrieval
- memory-utilizer
- chat-recovery-user-history
- local-chat-audit-persistence

### security-pqc
**Keywords:** pqc, dilithium, ml-dsa, scar, audit, vault, seal, red team, attestation, kill signal, panic, zero tolerance, red alert, mock, placeholder  

**Skills:**
- scar-log
- gateone-sovereign
- gateone-pqc-attestation
- sovereign-vault
- pqc-sovereign-persistence
- red-team-security
- kill-signal
- zero-tolerance
- sovereign-red-alert

### docs-deliverables
**Keywords:** pdf, docx, pptx, xlsx, report, slide, spreadsheet, whitepaper, signed pdf, documentation  

**Skills:**
- sovereign-docs
- sovereign-pdf-brain
- docx
- pdf
- pptx
- xlsx

### infra-code
**Keywords:** ci, github actions, pr checks, deploy, orchestrator, liveterminal, quadratchet, dns, tls, certificate, oauth, push repo  

**Skills:**
- sovereign-infra-stack
- sovereign-orchestrator-stack
- ci-debug
- sovereignty-github-pusher
- quadratchet-xai-live-terminal

### identity-tokens
**Keywords:** login, identity, profile, token, rotate key, credential, handoff, voice token  

**Skills:**
- user-login-id-read-learn
- api-token-rotation-handoff-hydration-refresh
- self-token-manager
- voice-token-patcher

### domain-projects
**Keywords:** sovereignty one, brine, mesh replicator, echo adoption, kiosk, appel420 escalate  

**Skills:**
- sovereignty-one
- mesh-replicator
- sovereignty-opar-echo-adoption
- kiosk-sovereign-assistant
- appel420-critical-escalation

### meta
**Keywords:** activate all skills, sync skills, which skill, skill helper, orchestrate, route task, create skill, loop guard, complexity routing  

**Skills:**
- skill-sync-orchestrator
- intelligent-routing
- loop-guard
- skill-creator
- attachment-manager

---

## Routing algorithm

```
intent = normalize(user_text_or_transcript)
tier = intelligent_routing(intent)   # prefer local-grok
domains = match_keywords(intent, catalog)
if user_requested_activate_all:
    arm domains from intent; mark other domains standby
skills = rank(domains, intent)[:5]
sync_required_fields(skills)
announce(skills, runtime=tier)
for skill in skills:
    load SKILL.md on local Grok and apply to task
record skill-sync event if scar-log armed
```

---

## Voice rules

- Prefer `voice-chat-routing` + `voice-chat-skill-connectors` when modality is voice.
- On panic / child-safety / kill phrases → `kill-signal` first; do not wait for other skills.
- Keep acknowledgements short; do heavy loads after the spoken plan.

## Text rules

- Longer announce plan is OK (bullet list of skills + fields synced).
- For pure coding tasks, pair `zero-tolerance` with domain skills (`ci-debug`, `sovereignty-github-pusher`, etc.).

---

## Related files

| File | Role |
|------|------|
| `SKILL.md` | Authoritative skill instructions (agent-loaded) |
| `skill-sync-orchestrator.md` | This consolidated human-readable doc |
| `references/skill-catalog.md` | Machine-oriented keyword map |
| `scripts/match_skills.py` | Offline matcher for catalog testing |

---

## Example

**User:** sync skills for pqc signed pdf and memory hydrate  

**Helper announce:**
```
Skill sync
- Intent: PQC-signed PDF with memory hydration
- Modality: text
- Runtime: local-grok
- Skills: sovereign-pdf-brain, sovereign-memory-hydration, scar-log, zero-tolerance
- Fields synced: memory, audit, zero-tolerance
```
