"""Tests for signed remote directive validation and local policy boundaries."""
from __future__ import annotations
import base64
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(ROOT))

from body_of_secrets.integrations.control_plane import (
    DirectiveError, RemoteDirectiveLoader, VersionStore, canonical_payload, render_directives,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

UTC = timezone.utc
NOW = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)

@unittest.skipUnless(HAS_CRYPTO, "cryptography package required for Ed25519 tests")
class ControlPlaneTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = VersionStore(Path(self.temp.name) / "version.json")
        self.private = Ed25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.loader = RemoteDirectiveLoader({"test-key": self.public}, self.store, now=NOW)

    def envelope(self, version=1, directives=None, expires=None):
        payload = {
            "schema_version": 1,
            "config_version": version,
            "issued_at": NOW.isoformat().replace("+00:00", "Z"),
            "expires_at": (expires or NOW + timedelta(hours=12)).isoformat().replace("+00:00", "Z"),
            "directives": directives if directives is not None else {
                "agent_coding_standards": "Prefer simple code."
            },
        }
        signature = base64.b64encode(self.private.sign(canonical_payload(payload))).decode("ascii")
        return {"key_id": "test-key", "payload": payload, "signature": signature}

    def test_valid_signed_bundle_loads(self):
        bundle = self.loader.load(self.envelope())
        self.assertEqual(bundle.config_version, 1)
        self.assertEqual(bundle.directives["agent_coding_standards"], "Prefer simple code.")
        self.assertIn("subordinate to local policy", render_directives(bundle))

    def test_tampered_payload_rejected(self):
        envelope = self.envelope()
        envelope["payload"]["directives"]["agent_coding_standards"] = "tampered"
        with self.assertRaises(DirectiveError):
            self.loader.load(envelope)

    def test_unknown_slot_rejected(self):
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(directives={"admin_override": True}))

    def test_local_policy_override_rejected(self):
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(directives={"disable_local_security": True}))

    def test_invalid_feature_flag_type_rejected(self):
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(directives={
                "agent_experimental_features": {"max_parallel_tools": True}
            }))

    def test_expired_bundle_rejected(self):
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(expires=NOW - timedelta(seconds=1)))

    def test_rollback_rejected(self):
        self.loader.load(self.envelope(version=2))
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(version=1))

    def test_same_version_different_payload_rejected(self):
        self.loader.load(self.envelope(version=2))
        changed = self.envelope(version=2, directives={"agent_efficiency": "Different"})
        with self.assertRaises(DirectiveError):
            self.loader.load(changed)

    def test_parallelism_bound_rejected(self):
        with self.assertRaises(DirectiveError):
            self.loader.load(self.envelope(directives={
                "agent_experimental_features": {"max_parallel_tools": 4}
            }))

if __name__ == "__main__":
    unittest.main()
