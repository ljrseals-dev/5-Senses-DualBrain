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


## Owner supremacy integration

The harness supports a separately authenticated owner decision path through
`ArtifactHarness(owner_authority=...)`. The owner override is bound to the
artifact ID, version and SHA-256 content digest. The current digest must be
present in supporting evidence.

- `approve` can satisfy the approval gate only when static artifact validation
  passes. It cannot waive failed validation.
- `authorize_exception` can authorize packaging despite a recorded validator
  or Expert rejection. The failed reasons remain in the packaged artifact's
  policy notes; the structured gate metadata carries the exception status,
  audit hash and expiry.
- Any content change, new draft acceptance, version change or expiry invalidates
  the in-memory authorization receipt.
- Neither action changes truth status, the human approval flag, Expert status,
  consent requirements, or the recorded validation result.
- Owner authorization of packaging is not authorization to send email, publish
  externally, bypass consent/suppression, or grant infrastructure privileges.

The host must supply real owner authentication. A test callback is not a
production identity provider. The audit hash chain is tamper-evident; durable
immutability requires separately administered append-only/WORM storage.
