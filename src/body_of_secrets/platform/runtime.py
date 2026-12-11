"""Fail-closed orchestration for the 5-Senses target platform.

Adapters are injected by the host. This module never shells out, opens sockets,
creates VMs, or grants OS privileges. Every adapter result is treated as untrusted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Protocol

class PlatformError(RuntimeError):
    """A required platform boundary failed or returned invalid evidence."""

class WorkflowState(str, Enum):
    REJECTED = "REJECTED"
    AWAITING_OWNER = "AWAITING_OWNER"
    RELEASE_AUTHORIZED = "RELEASE_AUTHORIZED"
    OWNER_AUTHORIZED_EXCEPTION = "OWNER_AUTHORIZED_EXCEPTION"

@dataclass(frozen=True)
class ResearchPlan:
    plan_id: str
    tasks: tuple[str, ...]
    constraints: tuple[str, ...]

@dataclass(frozen=True)
class ArtifactCandidate:
    artifact_id: str
    source_digest: str
    source_ref: str
    provenance: tuple[str, ...]

@dataclass(frozen=True)
class BuildReport:
    artifact_digest: str
    verification_passed: bool
    findings: tuple[str, ...]
    test_evidence: tuple[str, ...]
    compiler_identity: str

@dataclass(frozen=True)
class BrainCDecision:
    decision: str
    rationale: str
    evidence_refs: tuple[str, ...]

@dataclass(frozen=True)
class OwnerDecisionOverride:
    owner_id: str
    target: str
    scope: str
    expires_at: datetime
    authorized: bool
    audit_receipt: str

@dataclass(frozen=True)
class OwnerReleaseGrant:
    owner_id: str
    artifact_digest: str
    scope: str
    expires_at: datetime
    authorized: bool
    exception: bool = False
    audit_receipt: str = ""

class BrainCPort(Protocol):
    def authorize_intent(self, intent: str) -> BrainCDecision: ...
    def review_build(self, candidate: ArtifactCandidate, report: BuildReport) -> BrainCDecision: ...

class BrainLPort(Protocol):
    def propose_plan(self, intent: str) -> ResearchPlan: ...

class StackAlignPort(Protocol):
    def run_isolated_research(self, plan: ResearchPlan) -> ArtifactCandidate: ...

class FiveNinesPort(Protocol):
    def compile_and_verify(self, candidate: ArtifactCandidate) -> BuildReport: ...

class OwnerApprovalPort(Protocol):
    def override_intent_decision(self, intent: str, decision: BrainCDecision) -> OwnerDecisionOverride: ...
    def request_release(self, candidate: ArtifactCandidate, report: BuildReport,
                        brain_c_decision: BrainCDecision) -> OwnerReleaseGrant | None: ...

@dataclass(frozen=True)
class PlatformPorts:
    brain_c: BrainCPort
    brain_l: BrainLPort
    stackalign: StackAlignPort
    five_nines: FiveNinesPort
    owner: OwnerApprovalPort

@dataclass(frozen=True)
class PlatformResult:
    state: WorkflowState
    candidate: ArtifactCandidate | None
    build_report: BuildReport | None
    brain_c_decision: BrainCDecision | None
    owner_grant: OwnerReleaseGrant | OwnerDecisionOverride | None
    explanation: str

_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENTIFIER = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_ALLOWED_CONSTRAINTS = frozenset({
    "offline", "bounded", "no-network", "read-only-workspace",
    "resource-limited", "time-limited",
})
_REQUIRED_CONSTRAINTS = frozenset({"offline", "bounded", "no-network"})

class PlatformRuntime:
    """Coordinates platform adapters while keeping authority and execution separate."""
    MAX_INTENT_LENGTH = 4096
    MAX_PLAN_TASKS = 16
    MAX_PROVENANCE_ITEMS = 64
    MAX_TEXT_LENGTH = 4096

    def __init__(self, ports: PlatformPorts, designated_owner_id: str):
        if not isinstance(designated_owner_id, str) or not designated_owner_id.strip():
            raise ValueError("designated owner identity is required")
        self.ports = ports
        self.designated_owner_id = designated_owner_id

    @staticmethod
    def _clean_text(value: object, field: str, maximum: int = 4096) -> bool:
        return (isinstance(value, str) and bool(value.strip())
                and len(value) <= maximum
                and not any(ord(char) < 32 or ord(char) == 127 for char in value))

    def _validate_owner_record(self, record: object, *, digest: str | None = None,
                               override: bool = False) -> None:
        if record is None:
            raise PlatformError("owner authorization record is missing")
        if type(record.authorized) is not bool or not record.authorized:
            raise PlatformError("owner authorization is absent")
        if record.owner_id != self.designated_owner_id:
            raise PlatformError("owner authorization belongs to another identity")
        if not self._clean_text(record.scope, "owner scope", 256):
            raise PlatformError("owner authorization scope is invalid")
        if not isinstance(record.expires_at, datetime) or record.expires_at.tzinfo is None:
            raise PlatformError("owner authorization expiry must be timezone-aware")
        if record.expires_at <= datetime.now(timezone.utc):
            raise PlatformError("owner authorization has expired")
        if not self._clean_text(record.audit_receipt, "audit receipt", 512):
            raise PlatformError("owner authorization lacks a valid audit receipt")
        if override:
            if not self._clean_text(record.target, "override target", 4096):
                raise PlatformError("owner override target is invalid")
        else:
            if type(record.exception) is not bool:
                raise PlatformError("owner exception marker must be boolean")
            if not isinstance(record.artifact_digest, str) or not _SHA256.fullmatch(record.artifact_digest):
                raise PlatformError("owner grant artifact digest is invalid")
            if digest is not None and record.artifact_digest != digest:
                raise PlatformError("owner grant is bound to a different artifact digest")

    def _validate_plan(self, plan: object) -> None:
        if not self._clean_text(plan.plan_id, "plan id", 64) or not _IDENTIFIER.fullmatch(plan.plan_id):
            raise PlatformError("Brain-L plan identifier is invalid")
        if not isinstance(plan.tasks, tuple) or not 1 <= len(plan.tasks) <= self.MAX_PLAN_TASKS:
            raise PlatformError("research plan task count is outside the permitted bound")
        if any(not self._clean_text(task, "task", 64) or not _IDENTIFIER.fullmatch(task)
               for task in plan.tasks):
            raise PlatformError("research plan contains an invalid task identifier")
        if len(set(plan.tasks)) != len(plan.tasks):
            raise PlatformError("research plan contains duplicate tasks")
        if not isinstance(plan.constraints, tuple):
            raise PlatformError("research plan constraints must be a tuple")
        if any(not isinstance(item, str) for item in plan.constraints):
            raise PlatformError("research plan constraint has an invalid type")
        constraints = frozenset(plan.constraints)
        if len(constraints) != len(plan.constraints) or not constraints <= _ALLOWED_CONSTRAINTS:
            raise PlatformError("research plan contains duplicate or unknown constraints")
        if not _REQUIRED_CONSTRAINTS <= constraints:
            raise PlatformError("research plan must require offline, bounded, and no-network execution")

    def _validate_candidate(self, candidate: object) -> None:
        if not self._clean_text(candidate.artifact_id, "artifact id", 128):
            raise PlatformError("candidate artifact identity is invalid")
        if not isinstance(candidate.source_digest, str) or not _SHA256.fullmatch(candidate.source_digest):
            raise PlatformError("candidate must carry a canonical SHA-256 digest")
        if not self._clean_text(candidate.source_ref, "source reference", 512):
            raise PlatformError("candidate source reference is invalid")
        if (not isinstance(candidate.provenance, tuple)
                or not 1 <= len(candidate.provenance) <= self.MAX_PROVENANCE_ITEMS
                or any(not self._clean_text(item, "provenance item", 512)
                       for item in candidate.provenance)):
            raise PlatformError("candidate provenance is missing or malformed")

    def _validate_report(self, report: object, candidate: ArtifactCandidate) -> None:
        if report.artifact_digest != candidate.source_digest:
            raise PlatformError("compiler report digest does not match candidate")
        if type(report.verification_passed) is not bool:
            raise PlatformError("compiler verification status must be boolean")
        if not self._clean_text(report.compiler_identity, "compiler identity", 256):
            raise PlatformError("compiler identity is missing")
        if (not isinstance(report.findings, tuple)
                or any(not self._clean_text(item, "finding", 1024) for item in report.findings)):
            raise PlatformError("compiler findings are malformed")
        if (not isinstance(report.test_evidence, tuple) or not report.test_evidence
                or any(not self._clean_text(item, "test evidence", 512) for item in report.test_evidence)):
            raise PlatformError("compiler report lacks valid test evidence")

    @staticmethod
    def _validate_decision(decision: object) -> None:
        if decision.decision not in {"APPROVE", "REJECT"}:
            raise PlatformError("Brain-C returned an unknown decision state")
        if not isinstance(decision.evidence_refs, tuple):
            raise PlatformError("Brain-C evidence references are malformed")
        if any(not PlatformRuntime._clean_text(item, "decision evidence", 512)
               for item in decision.evidence_refs):
            raise PlatformError("Brain-C evidence reference is invalid")

    def run(self, intent: str) -> PlatformResult:
        if not self._clean_text(intent, "intent", self.MAX_INTENT_LENGTH):
            raise ValueError("intent must be non-empty, bounded text without control characters")

        intent_decision = self.ports.brain_c.authorize_intent(intent)
        self._validate_decision(intent_decision)
        intent_overridden = intent_decision.decision == "REJECT"
        if intent_overridden:
            override = self.ports.owner.override_intent_decision(intent, intent_decision)
            self._validate_owner_record(override, override=True)
            if override.target != "intent:" + intent:
                raise PlatformError("owner intent override is bound to a different target")

        plan = self.ports.brain_l.propose_plan(intent)
        self._validate_plan(plan)
        candidate = self.ports.stackalign.run_isolated_research(plan)
        self._validate_candidate(candidate)
        report = self.ports.five_nines.compile_and_verify(candidate)
        self._validate_report(report, candidate)
        decision = self.ports.brain_c.review_build(candidate, report)
        self._validate_decision(decision)

        needs_exception = (intent_overridden or decision.decision == "REJECT"
                           or not report.verification_passed)
        grant = self.ports.owner.request_release(candidate, report, decision)
        if grant is None or not getattr(grant, "authorized", False):
            return PlatformResult(WorkflowState.AWAITING_OWNER, candidate, report, decision,
                                  grant, "Explicit owner release authorization is still required.")
        self._validate_owner_record(grant, digest=report.artifact_digest)
        if needs_exception and not grant.exception:
            return PlatformResult(
                WorkflowState.AWAITING_OWNER, candidate, report, decision, grant,
                "AI rejection or failed verification remains in force; an explicit owner exception grant is required.",
            )
        if grant.exception:
            return PlatformResult(WorkflowState.OWNER_AUTHORIZED_EXCEPTION, candidate, report,
                                  decision, grant,
                                  "Owner-authorized exception recorded; original findings and verification status remain unchanged.")
        return PlatformResult(WorkflowState.RELEASE_AUTHORIZED, candidate, report, decision,
                              grant, "Owner-authorized release grant validated.")
