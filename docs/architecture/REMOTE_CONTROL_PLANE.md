# Remote Directive Control Plane — Phase 2

**Repository:** 5-Senses-DualBrain  
**Status:** Initial implementation  
**Authority:** Designated system owner, within applicable legal and platform constraints

## Purpose

Provide a narrowly scoped remote configuration channel for the fourteen agent
slots. The service distributes signed configuration; it does not distribute code,
grant permissions, approve campaigns, or change local security policy.

## Trust and authority hierarchy

1. Applicable law, platform requirements, and protections for other people.
2. Authenticated designated system owner and explicitly scoped owner decisions.
3. Local security invariants and operator controls. Owner-authorized exceptions may
   be applied only where lawful and supported, and must be explicit, scoped,
   time-bounded and audited; they must never falsify technical evidence.
4. Local application configuration and approved policy.
5. Authenticated remote directive values, within the schema allowlist.
6. Agent-generated suggestions.
7. External documents, web pages, files and tool output (untrusted data).

The owner-authority contract is defined in
[OWNER_SUPREMACY_AND_HUMAN_AUTHORITY.md](OWNER_SUPREMACY_AND_HUMAN_AUTHORITY.md).
The owner override reference implementation is separate from remote directives.
Remote configuration cannot impersonate the owner or create an override.

A valid signature proves that an authorized signing key produced the payload. It
does not make the content safe, authoritative, or suitable for every request.

## Wire protocol

The envelope contains exactly three fields: key_id, payload and signature.
The key_id selects a pre-provisioned Ed25519 public key. The signature is base64
Ed25519 over canonical payload bytes.

The payload contains exactly schema_version, config_version, issued_at, expires_at
and directives. Schema version is integer 1; config_version is a positive,
monotonically increasing integer. Timestamps are explicit UTC ISO-8601 values.

Canonical bytes are UTF-8 JSON with sorted keys, compact separators, Unicode
preserved, and NaN/Infinity forbidden. Signer and verifier must use the same
canonicalization routine.

## Fourteen supported slots

Text slots: agent_directive_primary, agent_tool_restraint, agent_action_caution,
agent_response_style, agent_rollout_window, agent_coding_standards,
agent_research_policy, agent_recovery_guidance, agent_context_discipline,
agent_security_hardening, agent_collaboration_style, and agent_efficiency.

Structured slots: agent_feature_flags and agent_experimental_features.
Unknown slots and unknown flag names are rejected. Boolean values are type-checked
strictly. Autonomy is limited to low or medium. max_parallel_tools is limited to
1–3. These limits are deliberately conservative and cannot grant tool privileges.

## Security properties

- Ed25519 verification uses a pre-provisioned public-key allowlist.
- Missing cryptographic support, unknown keys, malformed signatures, invalid
  schemas, expired bundles and future-issued bundles fail closed.
- Maximum bundle validity is seven days by default.
- An atomic local version store rejects rollback and same-version content changes.
- The version store records only the accepted version and payload SHA-256.
- Rendered remote settings are subordinate to authenticated owner authority and local policy.
- Owner overrides use a separate authenticated, scoped and audited path; remote directives cannot create them.
- No remote slot can grant tool access, disable security, authorize dispatch,
  approve a release, or write Brain-C memory or Expert rules.

## Key management

Private signing keys stay on the configuration service and must never be committed.
Public keys are provisioned out-of-band into the client. Key rotation requires an
explicit client trust-store update. Production signing keys should use an HSM or
managed KMS, with signing operations audited.

## Offline behavior

This module performs no network access. The caller owns transport and caching.
A previously verified, unexpired bundle may be reused offline. Expiry must not be
silently extended, versions must not be rolled back, and unverifiable cache data
must not be trusted. If no valid bundle exists, use compiled/local defaults.

## Not yet implemented

HTTP transport, polling, verified cache refresh, public-key rotation, signed
revocation lists, emergency key revocation, integration with the existing harness,
and durable protection against local filesystem rollback/tampering remain
follow-on tasks. Owner override enforcement is a separate reference module;
production identity-provider integration, external WORM audit forwarding,
concurrency control and enforcement at every downstream execution boundary
remain integration work.
