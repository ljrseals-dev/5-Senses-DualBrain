"""Fail-closed orchestration for the 5-Senses target platform.
Concrete adapters are injected by the host. No shell, network, VM creation or OS privilege grants occur here.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Protocol

class PlatformError(RuntimeError):
    """A required platform boundary failed or returned invalid evidence."""
class WorkflowState(str, Enum):
    REJECTED="REJECTED"; AWAITING_OWNER="AWAITING_OWNER"; RELEASE_AUTHORIZED="RELEASE_AUTHORIZED"; OWNER_AUTHORIZED_EXCEPTION="OWNER_AUTHORIZED_EXCEPTION"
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
    exception: bool=False
    audit_receipt: str=""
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
    def request_release(self, candidate: ArtifactCandidate, report: BuildReport, brain_c_decision: BrainCDecision) -> OwnerReleaseGrant: ...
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

class PlatformRuntime:
    """Coordinates the platform without confusing evaluation with authority."""
    def __init__(self, ports: PlatformPorts, designated_owner_id: str):
        if not isinstance(designated_owner_id, str) or not designated_owner_id.strip():
            raise ValueError("designated owner identity is required")
        self.ports=ports
        self.designated_owner_id=designated_owner_id
    def _validate_owner_record(self, record, digest: str | None=None):
        if record is None:
            raise PlatformError("owner authorization record is missing")
        if not record.authorized or record.owner_id != self.designated_owner_id:
            raise PlatformError("owner authorization is absent or belongs to another identity")
        if not record.scope.strip() or record.expires_at.tzinfo is None or record.expires_at <= datetime.now(timezone.utc):
            raise PlatformError("owner authorization scope or expiry is invalid")
        if not record.audit_receipt.strip():
            raise PlatformError("owner authorization lacks its audit receipt")
        if digest is not None and record.artifact_digest != digest:
            raise PlatformError("owner grant is bound to a different artifact digest")
    def run(self, intent: str) -> PlatformResult:
        if not isinstance(intent, str) or not intent.strip():
            raise ValueError("intent must be a non-empty string")
        intent_decision=self.ports.brain_c.authorize_intent(intent)
        intent_overridden = intent_decision.decision != "APPROVE"
        if intent_overridden:
            override=self.ports.owner.override_intent_decision(intent, intent_decision)
            self._validate_owner_record(override)
            if override.target != "intent:"+intent:
                raise PlatformError("owner intent override is bound to a different target")
        plan=self.ports.brain_l.propose_plan(intent)
        if not plan.plan_id or not plan.tasks or not plan.constraints:
            raise PlatformError("Brain-L returned an incomplete research plan")
        candidate=self.ports.stackalign.run_isolated_research(plan)
        if not candidate.artifact_id or not candidate.source_digest or not candidate.provenance:
            raise PlatformError("isolated research returned incomplete artifact provenance")
        report=self.ports.five_nines.compile_and_verify(candidate)
        if report.artifact_digest != candidate.source_digest:
            raise PlatformError("compiler report digest does not match candidate")
        if not report.compiler_identity or not report.test_evidence:
            raise PlatformError("compiler report lacks identity or test evidence")
        decision=self.ports.brain_c.review_build(candidate, report)
        needs_exception=(intent_overridden or decision.decision != "APPROVE" or not report.verification_passed)
        grant=self.ports.owner.request_release(candidate, report, decision)
        if grant is None:
            return PlatformResult(WorkflowState.AWAITING_OWNER,candidate,report,decision,None,"Owner approval adapter returned no decision.")
        if not grant.authorized:
            return PlatformResult(WorkflowState.AWAITING_OWNER,candidate,report,decision,grant,"Explicit owner release authorization is still required.")
        self._validate_owner_record(grant, report.artifact_digest)
        if needs_exception and not grant.exception:
            raise PlatformError("overriding an AI rejection or failed verification requires an exception grant")
        if grant.exception:
            return PlatformResult(WorkflowState.OWNER_AUTHORIZED_EXCEPTION,candidate,report,decision,grant,"Owner-authorized exception recorded; original findings and verification status remain unchanged.")
        return PlatformResult(WorkflowState.RELEASE_AUTHORIZED,candidate,report,decision,grant,"Owner-authorized release grant validated.")
