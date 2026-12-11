# TWO_BRAINS.md — Solving the Dual-Brain Problem

**Project:** 5-Senses — BODY OF SECRETS  
**Owner:** Lewis James Seals Jr.  
**Primary repo:** `ljrseals-dev/5-Senses`

---

## The problem

Two capable systems:

| Brain | Nature | Strength |
|-------|--------|----------|
| **Brain-C** (Classical) | 5-Senses: symbolic, rule-bound, offline, provenance-first | Authority, truth status, Expert rules, Memory, Archive |
| **Brain-L** (LLM / generative) | StackAlign marketing stack + any configured LLM provider | Copy, funnels, campaign variants, persuasive structure |

If both claim authority, you get:

- Competing truth
- Uncontrolled outbound claims
- Memory pollution from marketing drafts
- No clear path from “idea” → “money-safe campaign”

---

## The solution: one authority, one tool rail

```
                    AUTHORITY
┌─────────────────────────────────────────────┐
│           Brain-C  (5-Senses)               │
│  Expert · Truth status · Memory · Archive   │
│  Provider boundary · Offline classical path │
└──────────────────────┬──────────────────────┘
                       │ gates + provenance
                       ▼
┌─────────────────────────────────────────────┐
│         Artifact Harness (ljrseals-dev)     │
│  draft → validate → approve → package       │
└──────────┬───────────────────────┬──────────┘
           │                       │
           ▼                       ▼
   Brain-L tool rail          Canvi workspace
   (StackAlign + LLM)         (engineering evidence)
   generate candidates only   versioned publish only
```

**Rules:**

1. Brain-C is the only authority for truth, Expert rules, and Memory writes.
2. Brain-L produces **candidates** (copy, funnel steps, subject lines). Candidates are `observed-unverified` until Brain-C accepts them.
3. Nothing commercial leaves the system without:
   - Explicit human approval **or** Expert-approved policy
   - Consent / suppression check (StackAlign AudienceManager pattern)
   - Provenance record (who/what/when/digest)
4. Classical offline path never requires Brain-L or network.

---

## Money path (marketing & funnels)

```
1. Intent          5-Senses (or operator) states goal
2. Generate        Brain-L / StackAlign produces variants
3. Gate            Expert + policy + consent checks
4. Package         Artifact Harness → campaign artifact
5. Optional viz    Canvi (architecture / status boards)
6. Dispatch        StackAlign outbox only (lab / approved accounts)
7. Observe         Results return as observations — never auto-rules
```

Revenue activity is a **pipeline**, not a second brain.

---

## What is never allowed

- StackAlign or any LLM writing Expert rules directly
- Auto-publish of Memory / Archive / model weights into campaigns
- Production mailboxes for StackAlign (upstream SECURITY.md)
- Making Brain-L mandatory for classical startup
- Silent installers rewriting agent instructions

---

## Result

One intelligence system.  
One optional generative tool rail for marketing.  
One optional visualization rail for engineering.  
Clear path from idea → gated artifact → money-safe campaign.
