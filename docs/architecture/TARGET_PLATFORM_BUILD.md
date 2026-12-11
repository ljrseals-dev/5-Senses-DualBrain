# 5-Senses-DualBrain Target Platform Build

**Owner:** Lewis James Seals Jr.  
**Initial host target:** AlmaLinux/Rocky Linux 9 or 10, x86-64  
**Later target:** ARM64 after the x86-64 acceptance gate  
**Operating mode:** local-first, offline-capable, no unattended external dispatch

## Platform composition

| Layer | Responsibility | Authority boundary |
|---|---|---|
| 5-Senses / Brain-C | Classical reasoning, memory, evidence and internal adjudication | Authoritative AI reasoning subsystem; owner may override its decisions |
| DualBrain / Brain-L | Research plans and candidate generation | Untrusted proposal producer |
| StackAlign | Bounded isolated execution and microVM lifecycle | Executes only bounded, authorized jobs |
| BRICKS-64-MicroVM | Linux KVM guest isolation and host/guest protocol | Isolation substrate, not a policy authority |
| Five-Nines | Compile, test, scan and produce artifact evidence | Reports verification facts; cannot approve release |
| Owner authority | Authenticated approval, exception, suspension and revocation | Ultimate decision authority, with audit and applicable legal/platform constraints |

## Workflow

1. Brain-C evaluates the requested intent. An AI rejection can be overridden only by a separately authenticated and audited owner decision.
2. Brain-L proposes a bounded research plan. Its output is untrusted.
3. StackAlign runs the plan inside an isolated environment. The host adapter must enforce CPU, memory, time, filesystem and network policy.
4. Five-Nines compiles and verifies the resulting candidate and binds its report to the candidate digest.
5. Brain-C reviews the evidence. Its decision remains visible and can be overruled by the owner.
6. The designated owner explicitly authorizes release. The grant must identify the owner, artifact digest, scope, expiry and durable audit receipt.
7. Failed verification remains failed. A lawful owner exception is labelled OWNER_AUTHORIZED_EXCEPTION and is never relabelled as successful verification.

## Runtime contract

The Python runtime module implements the orchestration boundary using injected ports. No default adapter is supplied. The host must provide real Brain-C, Brain-L, StackAlign, Five-Nines and owner-approval adapters. Missing or invalid evidence fails closed. The runtime does not shell out, create microVMs, contact providers, deploy artifacts or send email by itself.

The owner adapter must call the authenticated owner-authority subsystem and return its audit receipt. A bare boolean or model-generated approval is insufficient. Execution adapters must independently enforce grant scope and expiry at the point of use; this runtime validates the grant before returning a release state but does not itself deploy the artifact.

## Host build profile

- x86-64 first on AlmaLinux/Rocky 9/10.
- StackAlign remains DNF-first and uses supported distribution packages; do not silently substitute Ubuntu assumptions.
- KVM support is a host capability gate, not assumed from the OS name. Confirm /dev/kvm, kernel configuration, virtualization extensions and permissions before enabling BRICKS-64-MicroVM.
- Offline mode is the default. Remote LLM providers and remote directive refresh are opt-in adapters and cannot grant privileges.
- No production email dispatch, public listener, automatic release or unattended apply is enabled by this build contract.

## Acceptance gates

1. Python package and tests pass on declared supported Python versions.
2. C++ 5-Senses core builds and VM arithmetic, stack-boundary and invalid-opcode tests pass independently.
3. Five-Nines binds outputs to SHA-256 artifact digests and records test/scan evidence.
4. StackAlign microVM adapter demonstrates resource limits, timeout, kill/reap, filesystem isolation and network-deny behavior.
5. BRICKS-64-MicroVM passes host/guest ABI, malformed-frame and KVM lifecycle tests on a real supported host.
6. Owner authentication, scoped expiry and external append-only audit forwarding are integrated and tested.
7. Release remains blocked until required gates are green and the owner explicitly authorizes it.

## Current implementation status

The Python orchestration contract and unit tests are added. Concrete subsystem adapters, host service packaging, KVM lifecycle verification, external WORM audit integration, deployment automation and end-to-end acceptance are not implemented by this change. Tests are not claimed as run until CI or a local supported host reports exact results.
