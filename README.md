# 5-Senses Dual-Brain Architecture

**BODY OF SECRETS** — Classical authority + gated marketing tool rail

Primary repository: `ljrseals-dev/5-Senses`  
Sidecars: StackAlign Email (Brain-L tool) · Canvi (engineering canvas)

---

## The requirement

> Use the LLM / StackAlign capability to build marketing and funnels for money  
> without creating a second uncontrolled brain.

## The design

| Role | System | Power |
|------|--------|-------|
| **Brain-C (authority)** | 5-Senses classical | Expert, truth status, Memory, Archive, offline path |
| **Brain-L (tool)** | StackAlign + LLM providers | Generate copy, funnel steps, variants — **candidates only** |
| **Harness** | `integrations/harness` | draft → validate → approve → package |
| **Canvas** | Canvi (optional) | Versioned engineering visibility |

**Money path:** generate → gate → package → (optional) StackAlign lab dispatch → observe results.

Nothing commercial ships without human or Expert approval + consent policy.

---

## Layout

```
5-Senses-DualBrain/
├── README.md
├── docs/
│   └── architecture/
│       ├── TWO_BRAINS.md
│       └── ARTIFACT_HARNESS.md
├── src/body_of_secrets/integrations/
│   ├── harness/          # Artifact pipeline (working)
│   └── stackalign/       # Draft generator rail (working, dispatch off)
└── tests/
    └── test_harness.py
```

This package is a **boundary implementation + architecture archive**.  
It does not install StackAlign, does not open production mailboxes, and does not modify the live 5-Senses tree until you merge it.

---

## Quick start

```bash
# tests
python tests/test_harness.py

# demo — draft only
python -m body_of_secrets.integrations.harness.cli_demo \
  --product "5-Senses" --audience "operators" --offer "gated pilot"

# demo — human approve + package
python -m body_of_secrets.integrations.harness.cli_demo --approve

# funnel candidates
python -m body_of_secrets.integrations.harness.cli_demo --funnel --approve
```

Run from the package root with `PYTHONPATH=src`.

---

## Hard rules (enforced in code)

1. Dispatch is **off** by default (`allow_dispatch=False`).
2. Lab mode only — production mailboxes forbidden.
3. Forbidden secret patterns reject validation.
4. Packaging requires `human_approved` or `expert_ok`.
5. Truth status on harness artifacts stays `observed-unverified`.

---

## Relationship to uploaded artifacts

| Artifact | Use |
|----------|-----|
| `5-Senses-architecture-*.zip` | Frozen classical architecture reference |
| `five_senses_ext*` / C++23 ext | Sensory + codec sidecar (unchanged) |
| `stackalign-email-v1.1.0.zip` | Upstream marketing stack (lab only, MIT) |
| This package | Dual-brain contract + working harness |

---

## Verdict

**IMPLEMENTATION SCAFFOLD — BOUNDARY READY**

- Working harness + draft rail + tests  
- No live SMTP, no Canvi install, no host repo mutation in this step  
- Ready to drop under `ljrseals-dev/5-Senses` as `body_of_secrets/integrations/` when authorized
