"""Owner-controlled delegated permission lifecycle tests."""
from __future__ import annotations

import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(ROOT))

from body_of_secrets.governance.owner_authority import (
    DelegationRegistry,
    HashChainAuditLog,
    OwnerAuthority,
    OwnerAuthorityError,
    OwnerOverride,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 11, 17, 0, 0, tzinfo=UTC)
OWNER = "Lewis James Seals Jr."
DELEGATION_ID = "agent-research-001"
DELEGATE_ID = "brain-l"


def make_override(action, *, authenticated=True, target=None, scope=None):
    return OwnerOverride(
        owner_id=OWNER,
        action=action,
        target=target or f"delegation:{DELEGATION_ID}",
        scope=scope or (
            f"delegate:{DELEGATE_ID}|permission:research|scope:offline-repository-analysis"
        ),
        reason=f"Owner explicitly authorizes {action} for this delegation.",
        risks=(
            "Security: permission is least-privilege and scoped.",
            "Privacy: no private data access beyond approved inputs.",
            "Legal: activity remains subject to applicable law.",
            "Operational: suspend immediately if unexpected behavior occurs.",
        ),
        original_ai_decision={
            "decision": "OWNER_REVIEW_REQUIRED",
            "delegation_id": DELEGATION_ID,
            "previous_status": "NONE",
        },
        supporting_evidence=("review:delegation-scope-001",),
        issued_at=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(hours=1),
        authentication_context={"authenticated": authenticated, "session": "test"},
        delegation_expires_at=(NOW + timedelta(hours=12)) if action == "grant" else None,
    )


def build_registry(root):
    authority = OwnerAuthority(
        OWNER,
        lambda owner, context: context.get("authenticated") is True,
        HashChainAuditLog(Path(root) / "audit.jsonl"),
        clock=lambda: NOW,
    )
    registry = DelegationRegistry(
        authority, Path(root) / "delegations.json", clock=lambda: NOW
    )
    return authority, registry


def test_owner_can_grant_suspend_resume_and_revoke_delegation():
    with tempfile.TemporaryDirectory() as tmp:
        authority, registry = build_registry(tmp)
        record = registry.grant(
            delegation_id=DELEGATION_ID,
            delegate_id=DELEGATE_ID,
            permission="research",
            scope="offline-repository-analysis",
            delegation_expires_at=NOW + timedelta(hours=12),
            authorization=make_override("grant"),
        )
        assert record.status == "ACTIVE"
        assert registry.is_allowed(DELEGATION_ID)

        record = registry.suspend(DELEGATION_ID, make_override("suspend"))
        assert record.status == "SUSPENDED"
        assert not registry.is_allowed(DELEGATION_ID)

        record = registry.resume(DELEGATION_ID, make_override("resume"))
        assert record.status == "ACTIVE"
        assert registry.is_allowed(DELEGATION_ID)

        record = registry.revoke(DELEGATION_ID, make_override("revoke"))
        assert record.status == "REVOKED"
        assert not registry.is_allowed(DELEGATION_ID)

        reloaded = DelegationRegistry(
            authority, Path(tmp) / "delegations.json", clock=lambda: NOW
        )
        assert reloaded.get(DELEGATION_ID).status == "REVOKED"
        assert not reloaded.is_allowed(DELEGATION_ID)


def test_unauthenticated_suspend_does_not_change_delegation():
    with tempfile.TemporaryDirectory() as tmp:
        _, registry = build_registry(tmp)
        registry.grant(
            delegation_id=DELEGATION_ID,
            delegate_id=DELEGATE_ID,
            permission="research",
            scope="offline-repository-analysis",
            delegation_expires_at=NOW + timedelta(hours=12),
            authorization=make_override("grant"),
        )
        try:
            registry.suspend(
                DELEGATION_ID, make_override("suspend", authenticated=False)
            )
        except OwnerAuthorityError as exc:
            assert "authentication failed" in str(exc)
        else:
            raise AssertionError("unauthenticated suspension must fail")
        assert registry.is_allowed(DELEGATION_ID)


def test_scope_mismatch_rejected_without_state_change():
    with tempfile.TemporaryDirectory() as tmp:
        _, registry = build_registry(tmp)
        try:
            registry.grant(
                delegation_id=DELEGATION_ID,
                delegate_id=DELEGATE_ID,
                permission="research",
                scope="offline-repository-analysis",
                delegation_expires_at=NOW + timedelta(hours=12),
                authorization=make_override("grant", scope="all-tools"),
            )
        except OwnerAuthorityError as exc:
            assert "does not match" in str(exc)
        else:
            raise AssertionError("mismatched owner scope must fail")
        assert registry.get(DELEGATION_ID) is None


def test_revoked_delegation_cannot_be_resumed_or_reused():
    with tempfile.TemporaryDirectory() as tmp:
        _, registry = build_registry(tmp)
        registry.grant(
            delegation_id=DELEGATION_ID,
            delegate_id=DELEGATE_ID,
            permission="research",
            scope="offline-repository-analysis",
            delegation_expires_at=NOW + timedelta(hours=12),
            authorization=make_override("grant"),
        )
        registry.revoke(DELEGATION_ID, make_override("revoke"))
        try:
            registry.resume(DELEGATION_ID, make_override("resume"))
        except OwnerAuthorityError as exc:
            assert "invalid delegation state" in str(exc)
        else:
            raise AssertionError("revoked delegation must not resume")
        try:
            registry.grant(
                delegation_id=DELEGATION_ID,
                delegate_id=DELEGATE_ID,
                permission="research",
                scope="offline-repository-analysis",
                delegation_expires_at=NOW + timedelta(hours=12),
                authorization=make_override("grant"),
            )
        except OwnerAuthorityError as exc:
            assert "already exists" in str(exc)
        else:
            raise AssertionError("revoked delegation ID must not be reused")


def test_tampered_delegation_state_fails_closed_against_audit():
    import json

    with tempfile.TemporaryDirectory() as tmp:
        authority, registry = build_registry(tmp)
        registry.grant(
            delegation_id=DELEGATION_ID,
            delegate_id=DELEGATE_ID,
            permission="research",
            scope="offline-repository-analysis",
            delegation_expires_at=NOW + timedelta(hours=12),
            authorization=make_override("grant"),
        )
        state_path = Path(tmp) / "delegations.json"
        state = json.loads(state_path.read_text())
        state[DELEGATION_ID]["status"] = "REVOKED"
        state_path.write_text(json.dumps(state))
        try:
            DelegationRegistry(authority, state_path, clock=lambda: NOW)
        except OwnerAuthorityError as exc:
            assert "refusing permissions" in str(exc)
        else:
            raise AssertionError("tampered delegation state must fail closed")
