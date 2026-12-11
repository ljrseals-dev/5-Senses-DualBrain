"""Owner override integration tests for the artifact harness."""
from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(ROOT))

from body_of_secrets.governance.owner_authority import (
    HashChainAuditLog, OwnerAuthority, OwnerOverride,
)
from body_of_secrets.integrations.harness import Artifact, ArtifactHarness, ArtifactKind

UTC = timezone.utc


def make_owner_override(artifact, authority, *, action="authorize_exception"):
    now = datetime.now(UTC)
    digest = artifact.recompute_digest()
    scope = f"artifact:{artifact.id}:version:{artifact.version}:sha256:{digest}"
    return OwnerOverride(
        owner_id="Lewis James Seals Jr.",
        action=action,
        target=artifact.id,
        scope=scope,
        reason="Explicit owner decision after reviewing the retained evidence.",
        risks=(
            "Security: scanner finding remains unresolved.",
            "Privacy: data exposure assessment recorded.",
            "Legal: applicable obligations reviewed; no prohibited action authorized.",
            "Operational: rollback and monitoring required.",
        ),
        original_ai_decision={
            "decision": "REJECT",
            "reason": "forbidden pattern detected",
            "verification_status": "FAILED",
        },
        supporting_evidence=(digest, "report:security-review-001"),
        issued_at=now - timedelta(seconds=1),
        expires_at=now + timedelta(hours=1),
        authentication_context={"authenticated": True, "session": "test"},
    )


def test_owner_exception_packages_without_rewriting_failed_validation():
    with tempfile.TemporaryDirectory() as tmp:
        authority = OwnerAuthority(
            "Lewis James Seals Jr.",
            lambda owner, context: context.get("authenticated") is True,
            HashChainAuditLog(Path(tmp) / "audit.jsonl"),
        )
        harness = ArtifactHarness(owner_authority=authority)
        artifact = Artifact(
            kind=ArtifactKind.CAMPAIGN_COPY,
            title="Candidate",
            body="contains api_key=deliberately-invalid-example",
        )
        harness.accept_draft(artifact)
        failed = harness.validate(artifact.id)
        assert not failed.ok
        assert any("forbidden pattern" in reason for reason in failed.reasons)

        receipt = harness.authorize_owner_override(
            artifact.id, make_owner_override(artifact, authority)
        )
        assert receipt.status == "OWNER_AUTHORIZED_EXCEPTION"

        packaged = harness.package(artifact.id)
        assert packaged.gates.owner_exception_status == "OWNER_AUTHORIZED_EXCEPTION"
        assert packaged.gates.owner_exception_audit_hash == receipt.audit_hash
        assert "forbidden pattern" in packaged.gates.policy_notes
        assert packaged.truth_status.value == "observed-unverified"
        assert packaged.gates.human_approved is False
        assert packaged.gates.expert_ok is False


def test_owner_approval_does_not_bypass_validation_failure():
    with tempfile.TemporaryDirectory() as tmp:
        authority = OwnerAuthority(
            "Lewis James Seals Jr.",
            lambda owner, context: context.get("authenticated") is True,
            HashChainAuditLog(Path(tmp) / "audit.jsonl"),
        )
        harness = ArtifactHarness(owner_authority=authority)
        artifact = Artifact(
            kind=ArtifactKind.CAMPAIGN_COPY,
            title="Candidate",
            body="contains password=not-a-real-secret",
        )
        harness.accept_draft(artifact)
        try:
            harness.authorize_owner_override(
                artifact.id, make_owner_override(artifact, authority, action="approve")
            )
        except PermissionError as exc:
            assert "failed validation" in str(exc)
        else:
            raise AssertionError("owner approve must not bypass validation findings")


def test_content_change_invalidates_previously_authorized_exception():
    with tempfile.TemporaryDirectory() as tmp:
        authority = OwnerAuthority(
            "Lewis James Seals Jr.",
            lambda owner, context: context.get("authenticated") is True,
            HashChainAuditLog(Path(tmp) / "audit.jsonl"),
        )
        harness = ArtifactHarness(owner_authority=authority)
        artifact = Artifact(
            kind=ArtifactKind.CAMPAIGN_COPY,
            title="Candidate",
            body="contains api_key=deliberately-invalid-example",
        )
        harness.accept_draft(artifact)
        harness.authorize_owner_override(
            artifact.id, make_owner_override(artifact, authority)
        )
        artifact.body += " changed after authorization"
        try:
            harness.package(artifact.id)
        except PermissionError as exc:
            assert "invalid, expired, or no longer matches" in str(exc)
        else:
            raise AssertionError("changed artifact must invalidate owner exception")


def test_owner_exception_requires_configured_authentication_boundary():
    harness = ArtifactHarness()
    artifact = Artifact(kind=ArtifactKind.CAMPAIGN_COPY, title="A", body="B")
    harness.accept_draft(artifact)
    try:
        harness.authorize_owner_override(
            artifact.id, make_owner_override(artifact, None)
        )
    except PermissionError as exc:
        assert "not configured" in str(exc)
    else:
        raise AssertionError("harness without owner authority must fail closed")
