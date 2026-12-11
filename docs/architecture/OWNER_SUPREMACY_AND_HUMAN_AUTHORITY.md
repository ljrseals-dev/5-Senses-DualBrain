# OWNER SUPREMACY AND HUMAN AUTHORITY

**Designated system owner:** Lewis James Seals Jr.  
**Applies to:** 5-Senses-DualBrain and connected systems operating under this governance contract.

## Principle

The designated owner of the AI system retains ultimate decision-making authority over system decisions, recommendations, policies, and delegated agent activities.

No AI subsystem, model, agent, remote directive, automated evaluator, or internal governance mechanism may permanently remove or silently diminish the owner's authority.

The owner may explicitly override, approve, reject, suspend, resume, or revoke delegated decisions and permissions.

## Override requirements

All overrides must:

- Authenticate the authorized owner.
- Record the decision, identity, timestamp, reason and affected scope.
- Preserve the original AI decision and supporting evidence.
- Identify any security, privacy, legal or operational risks.
- Apply only within the authorized scope and duration.
- Never misrepresent an exception as successful verification.

The owner remains accountable for authorized exceptions. Immutable audit evidence and applicable legal and platform constraints remain in force.

## Authority in operation

The owner may direct the system to reconsider or proceed despite an AI recommendation or internal rejection. An override is an authorization decision, not a rewrite of technical facts: failed tests remain failed, vulnerabilities remain recorded, and unverified claims remain unverified.

Overrides affecting safety-critical, security-sensitive, privacy-sensitive, production, or external actions require explicit scope and confirmation. Where applicable law, platform requirements, or controls protecting other people prohibit an action, owner authority does not erase those constraints.

The system must provide a safe stop and permission-revocation path. Remote configuration and delegated agents may not disable, conceal, or bypass owner authentication and audit requirements.

## Governing statement

**The AI advises. The AI evaluates. The AI executes within delegated authority. The owner retains ultimate control.**

---

This document establishes the owner-authority contract. Implementations must enforce it through authenticated controls, scoped authorization, durable audit records, and explicit exception handling; a written policy alone is not proof that those mechanisms are implemented.


## Phase 2 reference implementation status

The Python governance module at
`src/body_of_secrets/governance/owner_authority.py` provides a reference
authorization boundary:

- The host must inject an authenticator. There is no built-in password, session,
  token, or identity-provider implementation, and no default allow path.
- The configured designated-owner identity is compared before authorization.
- Overrides require a reason, explicit target and scope, risk assessment,
  original AI decision, evidence references, issue time and expiry.
- Override duration is bounded by the configured maximum (24 hours by default).
- A hash-chained JSONL audit record is appended and fsynced before an authorization
  receipt is returned. The receipt labels the action as an owner-authorized
  exception and records that verification status was not changed.
- Invalid authentication, malformed scope/evidence, expired or overlong
  overrides, and an invalid audit chain fail closed.

**Important limitations:** the hash chain is tamper-evident, not immutable against
a privileged filesystem administrator. Production deployments must forward audit
events to separately administered append-only/WORM storage, protect the host
authentication provider and signing/session material, and enforce concurrency
controls around audit appends. This reference module does not itself execute
actions, grant operating-system permissions, integrate with Brain-C's decision
store, or prove that downstream tools enforce the returned scope. Callers must
check receipt scope and expiry at the point of execution and must preserve all
failed verification results.

The test suite includes success, wrong-owner, failed-authentication, expiry,
duration, missing-risk, missing-evidence and audit-tampering cases. Tests have
not yet been executed in this environment.


## Artifact harness enforcement

The artifact harness accepts owner-authorized actions only when an
`OwnerAuthority` instance is explicitly injected. The harness binds the override
to the exact artifact ID, version and SHA-256 digest. The digest must also appear
in the override's supporting-evidence references.

- An owner `approve` decision may satisfy the approval gate only when ordinary
  artifact validation passes. It cannot waive a failed validation.
- An owner `authorize_exception` decision may authorize packaging despite a
  recorded harness/Expert rejection. The original gate findings are retained in
  the packaged artifact's policy notes and the exception's audit hash, status and
  expiry are stored as structured gate metadata.
- The exception receipt is held by the harness instance and is checked against
  the artifact ID, version, current digest, action and expiry at packaging time.
  Content changes or a new artifact version invalidate the receipt.
- Neither action changes `truth_status`, `human_approved`, `expert_ok`, or the
  original validation findings into a successful verification result.

The risk assessment must explicitly address security, privacy, legal and
operational domains. The host authenticator remains responsible for verifying
the actual owner session; a boolean in caller-supplied context is only suitable
for tests, not production authentication.

This integration authorizes a package workflow decision only. It does not
authorize SMTP dispatch, production release, system-level privilege escalation,
or bypass of consent/suppression requirements. Those execution boundaries must
independently verify their own approvals, consent state and owner-authorization
scope.


## Delegated permission control

The `DelegationRegistry` reference implementation adds owner-authenticated
`grant`, `suspend`, `resume` and `revoke` transitions. Each operation is
bound to a delegation ID, delegate identity, permission and exact scope. Grants
also bind the delegation expiry in the owner audit record.

- Suspended, revoked, missing and expired delegations are denied by
  `is_allowed()`.
- Revoked IDs cannot be resumed or reused.
- State is persisted with atomic replacement and fsync.
- On reload, the registry verifies the audit hash chain and replays each
  delegation's owner-authorized transition history. State that is missing,
  rolled back or inconsistent with the audit history fails closed.
- The host must call `is_allowed()` at every tool/agent execution boundary;
  registering a delegation does not automatically intercept external tools.

The registry and local state file remain a reference implementation. A
privileged administrator able to rewrite both local state and audit files can
still tamper with them. Production requires separately administered WORM audit
storage, filesystem/host hardening, and concurrency protection. The registry
does not itself revoke credentials in external providers or terminate already
running tasks; those actions require adapters at the corresponding execution
boundaries.
