# Target Platform Security Hardening Baseline

**Applies to:** 5-Senses-DualBrain host integration on AlmaLinux/Rocky Linux 9/10 x86-64  
**Default posture:** deny by default, offline by default, no unattended release  
**Owner:** Lewis James Seals Jr.

This is a deployment baseline and acceptance checklist, not a claim that the host has already been hardened. The runtime in this repository is an orchestration library; it does not configure the operating system.

## 1. Trust boundaries

- Brain-L output, research plans, model output, remote directives and adapter responses are untrusted input.
- Brain-C decisions are authoritative AI evaluations, but the designated owner can explicitly overrule them through authenticated, scoped, expiring and audited decisions.
- StackAlign is the isolation boundary. A Python interface or a plan constraint does not itself create a sandbox.
- Five-Nines reports compiler and test evidence. It does not authorize release.
- The owner adapter must authenticate the designated owner independently of any model, agent, request body or remote directive.
- The host must re-check authorization at the point of execution. A previously validated grant is not a reusable bearer token.

## 2. Runtime validation added

The target runtime now rejects:
- Empty, oversized or control-character-bearing intent and adapter text.
- Unknown Brain-C decision states.
- Research plans with more than 16 tasks, duplicate or malformed task identifiers, unknown constraints, or without offline, bounded and no-network.
- Candidate digests that are not canonical sha256: plus 64 lowercase hexadecimal characters.
- Missing or malformed provenance, compiler identity, findings or test evidence.
- Compiler reports whose artifact digest differs from the candidate.
- Non-boolean verification status.
- Owner records with the wrong identity, missing audit receipt, invalid scope, naive/expired timestamps, or artifact digest mismatch.
- AI rejections or failed verification presented as ordinary release; these require an explicit owner exception and retain their original status.

These checks are input validation, not proof that StackAlign enforces isolation or Five-Nines performed trustworthy builds.

## 3. AlmaLinux/Rocky host controls

Before enabling any execution adapter:

1. Keep SELinux enforcing. Do not solve integration failures by disabling SELinux.
2. Keep the host firewall enabled; permit only explicitly required management traffic. Do not expose the orchestration API publicly by default.
3. Run services as dedicated unprivileged identities. Do not run Brain-L, model workers, compilers or parsers as root.
4. Keep secrets outside the repository and ordinary environment dumps. Provision signing and owner-authentication keys out-of-band; restrict read access and support rotation/revocation.
5. Use a dedicated, quota-limited workspace for candidate artifacts. Separate source, build output, cache and audit storage.
6. Make the default research network policy deny egress. Add narrow destinations only for an explicitly approved workflow; remote directive retrieval must never grant tool or OS privileges.
7. Enforce CPU, memory, process-count, disk, file-size and wall-clock limits outside the Python process, using StackAlign/cgroups and VM controls.
8. Require a read-only base image, ephemeral writable scratch space, bounded mounts, no host socket mounts, and no host credential mounts inside guests.
9. Pin distribution packages and verify repository metadata/signatures. Do not download and execute install scripts at runtime.
10. Forward audit records to separately administered append-only/WORM storage. Local hash chains alone are not immutable against a privileged host administrator.
11. Keep backups of owner key metadata, policy state and audit checkpoints. Test restoration and revocation.
12. Log security events without writing secrets, access tokens, private keys or full sensitive prompts.

## 4. systemd service profile requirements

Any future service unit must be reviewed against the installed host's systemd version and actual writable paths. At minimum evaluate:
- NoNewPrivileges=yes
- PrivateTmp=yes
- ProtectSystem=strict
- ProtectHome=yes
- ProtectKernelTunables=yes
- ProtectKernelModules=yes
- ProtectControlGroups=yes
- RestrictSUIDSGID=yes
- LockPersonality=yes
- RestrictRealtime=yes
- UMask=0077
- MemoryMax, TasksMax, CPUQuota and LimitNOFILE
- a narrow ReadWritePaths allowlist
- RestrictAddressFamilies and IPAddressDeny=any unless a documented adapter requires network access

Do not copy these settings blindly: verify compatibility with KVM device access, cgroup delegation, SELinux policy and the chosen service architecture. The orchestration process should not receive /dev/kvm or privileged cgroup access unless its specific adapter requires it; prefer a narrow StackAlign broker.

## 5. KVM and microVM gates

Do not enable BRICKS-64-MicroVM based only on the presence of /dev/kvm. Acceptance must prove:
- guest lifecycle, timeout, kill and reap behavior;
- cgroup CPU, memory, PID and I/O limits;
- filesystem and mount isolation;
- network denial by default;
- no host credential or socket exposure;
- seccomp and capability reduction;
- malformed host/guest frame rejection;
- bounded output and protection against guest output flooding;
- crash, OOM and host-restart recovery;
- guest kernel, initramfs and image digest verification.

A failed or missing isolation check blocks dispatch. No automatic fallback to an in-process or host-shell executor is permitted.

## 6. Owner authority and audit

Owner actions must be authenticated by the host identity provider, not by a prompt or model claim. Every override record must bind:
- owner identity and authentication context;
- decision, reason and timestamp;
- target artifact/intent and exact scope;
- expiry/duration;
- security, privacy, legal and operational risk assessment;
- original AI decision and evidence references;
- durable audit receipt.

Owner authority is retained. Applicable law and platform constraints remain in force. An exception is an exception, never a passing test or clean security result. Revocation must be checked at every execution boundary and must stop or cancel delegated work where the host adapter can do so.

## 7. Release gates

No production deployment until all are evidenced:
- supported Python test matrix green;
- C++ VM correctness and sanitizer tests green;
- reproducible compiler/build evidence and artifact digest binding;
- real KVM isolation and resource-limit tests green;
- SELinux/firewall/service hardening reviewed on target EL9/EL10 host;
- owner authentication and audit forwarding tested, including key rotation and revocation;
- offline boot and recovery tested;
- end-to-end acceptance completed with no missing or skipped required gates.

## 8. Current status

The Python runtime input-validation and fail-closed checks, plus adversarial unit tests, are included in the hardening branch. This change does not install or configure EL9/EL10, SELinux, firewalld, systemd, cgroups, KVM, WORM storage or identity providers. No production-hardening claim is made until those host-level controls are implemented and tested.
