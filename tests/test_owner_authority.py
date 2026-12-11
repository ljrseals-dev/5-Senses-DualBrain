"""Tests for owner supremacy and explicit, auditable override handling."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(ROOT))

from body_of_secrets.governance.owner_authority import (
    HashChainAuditLog,
    OwnerAuthority,
    OwnerAuthorityError,
    OwnerOverride,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)


class OwnerAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "audit" / "owner.jsonl"
        self.audit = HashChainAuditLog(self.path)
        self.authority = OwnerAuthority(
            "Lewis James Seals Jr.",
            lambda owner, context: context.get("authenticated") is True,
            self.audit,
            clock=lambda: NOW,
        )

    def override(self, **changes):
        values = {
            "owner_id": "Lewis James Seals Jr.",
            "action": "authorize_exception",
            "target": "release:build-123",
            "scope": "staging environment only",
            "reason": "Owner accepts a documented, bounded exception pending remediation.",
            "risks": (
                "Security: scanner finding remains unresolved.",
                "Privacy: no personal data exposure identified; verify before deployment.",
                "Legal: deployment remains subject to applicable obligations.",
                "Operational: rollback may be required.",
            ),
            "original_ai_decision": {
                "decision": "REJECT",
                "finding_ids": ["VULN-42"],
                "verification_status": "FAILED",
            },
            "supporting_evidence": ("sha256:artifact-digest", "report:scan-2026-12-11"),
            "issued_at": NOW - timedelta(minutes=1),
            "expires_at": NOW + timedelta(hours=1),
            "authentication_context": {"authenticated": True, "session": "test-session"},
        }
        values.update(changes)
        return OwnerOverride(**values)

    def test_authenticated_owner_can_authorize_scoped_exception(self):
        receipt = self.authority.authorize(self.override())
        self.assertEqual(receipt.status, "OWNER_AUTHORIZED_EXCEPTION")
        self.assertEqual(receipt.audit_sequence, 1)
        record = json.loads(self.path.read_text().splitlines()[0])
        self.assertEqual(record["owner_id"], "Lewis James Seals Jr.")
        self.assertEqual(record["original_ai_decision"]["decision"], "REJECT")
        self.assertEqual(record["original_ai_decision"]["verification_status"], "FAILED")
        self.assertEqual(record["verification_status"], "NOT_CHANGED_BY_OVERRIDE")
        self.assertEqual(record["scope"], "staging environment only")
        self.assertIn("record_hash", record)

    def test_unauthenticated_owner_rejected(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(authentication_context={"authenticated": False}))
        self.assertFalse(self.path.exists())

    def test_wrong_owner_rejected(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(owner_id="someone-else"))
        self.assertFalse(self.path.exists())

    def test_expired_override_rejected(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(expires_at=NOW - timedelta(seconds=1)))
        self.assertFalse(self.path.exists())

    def test_override_duration_bounded(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(expires_at=NOW + timedelta(days=2)))
        self.assertFalse(self.path.exists())

    def test_missing_risk_assessment_rejected(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(risks=()))
        self.assertFalse(self.path.exists())


    def test_incomplete_risk_domains_rejected(self):
        incomplete = ("Security: finding remains.", "Privacy: reviewed.")
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(risks=incomplete))
        self.assertFalse(self.path.exists())

    def test_missing_evidence_rejected(self):
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override(supporting_evidence=()))
        self.assertFalse(self.path.exists())

    def test_audit_tampering_blocks_future_override(self):
        self.authority.authorize(self.override())
        lines = self.path.read_text().splitlines()
        record = json.loads(lines[0])
        record["reason"] = "tampered"
        self.path.write_text(json.dumps(record) + "\n")
        with self.assertRaises(OwnerAuthorityError):
            self.authority.authorize(self.override())
        self.assertEqual(len(self.path.read_text().splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
