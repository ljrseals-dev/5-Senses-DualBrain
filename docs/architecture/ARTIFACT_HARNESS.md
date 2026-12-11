# ARTIFACT_HARNESS.md — ljrseals-dev Marketing Artifact Pipeline

## Purpose

Convert generative marketing output into **controlled, provenance-bearing artifacts** that 5-Senses can accept, reject, or hold.

## Artifact lifecycle

| Stage | Name | Owner | Status |
|-------|------|-------|--------|
| 0 | intent | Operator / 5-Senses | stated |
| 1 | draft | Brain-L / StackAlign | observed-unverified |
| 2 | validated | Harness validators | checked |
| 3 | approved | Human or Expert policy | authorized |
| 4 | packaged | Harness | immutable version |
| 5 | published | StackAlign / Canvi (optional) | external |
| 6 | observed | 5-Senses | results only |

## Artifact schema (minimal)

```json
{
  "id": "art_...",
  "kind": "campaign_copy | funnel_step | subject_line | landing_outline",
  "title": "...",
  "body": "...",
  "sensitivity": "public | internal | restricted",
  "truth_status": "observed-unverified",
  "provenance": {
    "generator": "stackalign | provider:<name> | human",
    "model_or_tool": "...",
    "source_commit": "...",
    "created_at": 0,
    "content_sha256": "..."
  },
  "gates": {
    "expert_ok": false,
    "consent_required": true,
    "human_approved": false
  },
  "version": 1
}
```

## Hard gates before stage 5

1. `sensitivity` is not `restricted` unless explicitly allowed.
2. No raw Memory keys, Archive blobs, API keys, or PII dumps in `body`.
3. `human_approved` **or** Expert policy match.
4. If outbound email: StackAlign-style consent/suppression must pass.
5. Provenance digest matches content.

## Integration points

- **5-Senses Provider boundary** — Brain-L calls go through existing `LLMProvider` when generation is internal.
- **StackAlign** — campaign engine + audience-manager for dispatch and consent.
- **Canvi** — optional publish of approved engineering/status artifacts only.
