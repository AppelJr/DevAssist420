Grok skills gateway verifier protocol 

/root/.grok/skills/skill-creator/SKILL.md


which node && node --version; which python3 && python3 --version; ls /home/workdir/.grok/skills/ | head -20


mkdir -p /home/workdir/artifacts/builder-identity-gateway && ls /home/workdir/.grok/skills/skill-creator/scripts/


find /root/.grok/skills/skill-creator -type f 2>/dev/null; ls /home/workdir/.grok/skills/ | wc -l

/home/workdir/artifacts/builder-identity-gateway/gateway-verifier.ts



cd /home/workdir/artifacts/builder-identity-gateway && npx --yes ts-node gateway-verifier.ts 2>&1



cd /home/workdir/artifacts/builder-identity-gateway && npx --yes esbuild gateway-verifier.ts --bundle --platform=node --outfile=gateway-verifier.js 2>&1 && node gateway-verifier.js 2>&1



/home/workdir/artifacts/builder-identity-gateway/gateway_verifier.py


cd /home/workdir/artifacts/builder-identity-gateway && python3 gateway_verifier.py



bash /root/.grok/skills/skill-creator/scripts/init-skill.sh sovereign-artifact-library /home/workdir/.grok/skills --resources scripts,references


/home/workdir/.grok/skills/sovereign-artifact-library/SKILL.md



cat > /home/workdir/.grok/skills/sovereign-artifact-library/SKILL.md << 'EOF'
---
name: sovereign-artifact-library
description: Open and retrieve the sovereign project library of existing builds, tools, playbooks, gateway verifiers, identity layers, incident response artifacts, and reusable code. Use when the user asks to list, find, open, reuse, or continue work on prior projects, tools, builds, PDFs, HTML playbooks, gateway code, or any previously created sovereign artifact.
---

# Sovereign Artifact Library

Catalog and retrieval layer for durable artifacts already produced in this environment. Prefer reusing an existing artifact over regenerating it.

## When to Activate

- User asks to open, list, find, retrieve, or reuse prior work
- User references "the library", "our projects", "existing builds", "previous playbook", "gateway verifier", "builder identity", or similar
- Continuing development that should start from a known artifact rather than from scratch

## Library Index (primary locations)

| Category | Path | Notes |
|----------|------|-------|
| Incident Playbook (PDF) | `/home/workdir/artifacts/AI_Cluster_Incident_Playbook.pdf` | 16-page ISO/NIST IR booklet |
| Incident Playbook (HTML print) | `/home/workdir/artifacts/AI_Cluster_Incident_Playbook_Print.html` | Browser print-to-PDF shell |
| Builder Identity Gateway | `/home/workdir/artifacts/builder-identity-gateway/` | v3 verifier + full test matrix |
| Gateway verifier (Python) | `/home/workdir/artifacts/builder-identity-gateway/gateway_verifier.py` | 14/14 tests passing |
| Skills root | `/home/workdir/.grok/skills/` | All user and sovereign skills |
| Artifacts root | `/home/workdir/artifacts/` | Generated PDFs, HTML, code, exports |

## Required Behavior

1. **List first when asked to "open the library"**  
   Run a directory listing of `/home/workdir/artifacts/` and `/home/workdir/.grok/skills/` and present a concise categorized inventory.

2. **Retrieve by name or purpose**  
   When the user names a project, tool, or artifact, locate the matching path and either:
   - read key files, or
   - summarize structure and entry points, or
   - load the relevant code/PDF/HTML for continued work.

3. **Prefer reuse**  
   Before creating a new playbook, verifier, schema, or skill, check whether an existing artifact already covers the need. Surface it and ask whether to extend or replace.

4. **Preserve provenance**  
   When reusing, note the source path and any version/test status (e.g. "gateway_verifier.py — 14/14 tests passed").

5. **Do not invent missing artifacts**  
   If the requested item is not present, say so clearly and offer to create it.

## Common Retrieval Patterns

- "Open the incident playbook" → surface both the PDF and the HTML print version.
- "Show the builder identity / gateway verifier" → open `gateway_verifier.py` and report test status.
- "What skills do we have?" → list `/home/workdir/.grok/skills/` with short descriptions from each SKILL.md frontmatter when useful.
- "Continue the authorization work" → load the Builder Identity v3 verifier and the latest design notes.

## Scripts

- `scripts/list-library.sh` — quick inventory of artifacts and skills.

## References

- `references/artifact-map.md` — longer mapping of known deliverables and their roles.
EOF



cat > /home/workdir/.grok/skills/sovereign-artifact-library/scripts/list-library.sh << 'EOF'
#!/usr/bin/env bash
set -euo pipefail

echo "=== ARTIFACTS ==="
find /home/workdir/artifacts -maxdepth 2 -type f \( -name "*.pdf" -o -name "*.html" -o -name "*.py" -o -name "*.ts" -o -name "*.md" -o -name "*.json" \) 2>/dev/null | sort

echo ""
echo "=== SKILLS ==="
for d in /home/workdir/.grok/skills/*/; do
  name=$(basename "$d")
  desc=""
  if [[ -f "$d/SKILL.md" ]]; then
    desc=$(grep -m1 '^description:' "$d/SKILL.md" 2>/dev/null | sed 's/^description: //' | cut -c1-90)
  fi
  printf "%-40s %s\n" "$name" "$desc"
done
EOF
chmod +x /home/workdir/.grok/skills/sovereign-artifact-library/scripts/list-library.sh

cat > /home/workdir/.grok/skills/sovereign-artifact-library/references/artifact-map.md << 'EOF'
# Artifact Map

## Incident Response
- `AI_Cluster_Incident_Playbook.pdf` — 16-page print-ready booklet (ISO/IEC 27035 + NIST 800-61)
- `AI_Cluster_Incident_Playbook_Print.html` — full HTML print-to-PDF shell with all six stages

## Builder Identity / Authorization
- `builder-identity-gateway/gateway_verifier.py` — v3 fail-closed verifier, 14/14 tests
- Design history lives in conversation; verifier encodes lifetime, audience, per-resource grants, request-bound proofs, confirmation, audit-as-authorization, revocation freshness

## Skills of note
- `gateone-sovereign`, `gateone-pqc-attestation` — PQC / enclave
- `scar-log`, `sovereign-persistent-brain` — audit and memory
- `sovereign-docs`, `sovereign-pdf-brain` — documentation generation
- `decision-gate` — Accept/Decline/Discuss surfaces
- `zero-tolerance` — no mocks / production-only

Update this map when major new durable artifacts are added.
EOF

bash /root/.grok/skills/skill-creator/scripts/validate-skill.sh /home/workdir/.grok/skills/sovereign-artifact-library 2>&1 || true

