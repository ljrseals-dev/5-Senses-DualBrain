from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from ...governance.owner_authority import (
    OwnerAuthority,
    OwnerOverride,
    OverrideReceipt,
)
from .artifact import Artifact, Sensitivity


_FORBIDDEN = [
    re.compile(r"(?i)api[_-]?key\s*[:=]"),
    re.compile(r"(?i)secret\s*[:=]"),
    re.compile(r"(?i)password\s*[:=]"),
    re.compile(r"(?i)BEGIN (RSA |OPENSSH )?PRIVATE KEY"),
    re.compile(r"(?i)sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"(?i)xox[baprs]-[0-9a-zA-Z-]{10,}"),
]


@dataclass
class GateResult:
    ok: bool
    reasons: list[str] = field(default_factory=list)

    def reject(self, reason: str) -> "GateResult":
        self.ok = False
        self.reasons.append(reason)
        return self


class ArtifactHarness:
    """Gated artifact pipeline with a separate authenticated owner exception path.

    Owner exceptions authorize a scoped workflow decision; they do not change
    validation findings, truth status, or the underlying evidence.
    """

    def __init__(
        self,
        *,
        allow_restricted: bool = False,
        expert_checker: Callable[[Artifact], bool] | None = None,
        owner_authority: OwnerAuthority | None = None,
    ) -> None:
        self.allow_restricted = allow_restricted
        self.expert_checker = expert_checker
        self.owner_authority = owner_authority
        self._store: dict[str, Artifact] = {}
        self._owner_receipts: dict[str, tuple[OverrideReceipt, str, int, tuple[str, ...]]] = {}

    def accept_draft(self, artifact: Artifact) -> Artifact:
        artifact.recompute_digest()
        artifact.gates.human_approved = False
        artifact.gates.expert_ok = False
        artifact.gates.owner_exception_status = ""
        artifact.gates.owner_exception_audit_hash = ""
        artifact.gates.owner_exception_expires_at = ""
        self._owner_receipts.pop(artifact.id, None)
        self._store[artifact.id] = artifact
        return artifact

    def validate(self, artifact_id: str) -> GateResult:
        art = self._require(artifact_id)
        result = GateResult(ok=True)

        if not art.title.strip():
            result.reject("empty title")
        if not art.body.strip():
            result.reject("empty body")
        if art.sensitivity == Sensitivity.RESTRICTED and not self.allow_restricted:
            result.reject("restricted sensitivity not allowed by policy")

        for pat in _FORBIDDEN:
            if pat.search(art.body) or pat.search(art.title):
                result.reject(f"forbidden pattern: {pat.pattern}")

        expected = art.provenance.content_sha256
        actual = art.calculate_digest()
        if expected and expected != actual:
            result.reject("content digest mismatch")
        return result

    def approve(
        self,
        artifact_id: str,
        *,
        human: bool = False,
        run_expert: bool = True,
    ) -> GateResult:
        art = self._require(artifact_id)
        result = self.validate(artifact_id)
        if not result.ok:
            return result

        if run_expert and self.expert_checker is not None:
            art.gates.expert_ok = bool(self.expert_checker(art))
            if not art.gates.expert_ok:
                result.reject("expert checker denied")
        elif run_expert and self.expert_checker is None:
            art.gates.expert_ok = False

        if human:
            art.gates.human_approved = True
        if not (art.gates.human_approved or art.gates.expert_ok):
            result.reject("requires human_approved or expert_ok")
        return result

    def authorize_owner_override(
        self, artifact_id: str, override: OwnerOverride
    ) -> OverrideReceipt:
        """Authorize an exception bound to the current artifact digest and version.

        The caller cannot supply a free-form target/scope: both are checked
        against the stored artifact. A new draft or content mutation invalidates
        the stored receipt at package time.
        """
        if self.owner_authority is None:
            raise PermissionError("owner authority provider is not configured")
        art = self._require(artifact_id)
        digest = art.calculate_digest()
        if digest != art.provenance.content_sha256:
            raise PermissionError("artifact changed since draft acceptance; re-accept as a new draft")
        expected_scope = f"artifact:{art.id}:version:{art.version}:sha256:{digest}"
        if override.target != art.id or override.scope != expected_scope:
            raise PermissionError("owner override target/scope does not match this artifact version")
        if digest not in override.supporting_evidence:
            raise PermissionError("owner override evidence must include the current artifact SHA-256")
        if override.action not in {"approve", "authorize_exception"}:
            raise PermissionError("this harness accepts only owner approve/exception actions")
        validation = self.validate(artifact_id)
        current_gate = self.approve(artifact_id, human=False, run_expert=True)
        if override.action == "approve" and not validation.ok:
            raise PermissionError("owner approval cannot bypass failed validation; use an explicit exception")
        receipt = self.owner_authority.authorize(override)
        self._owner_receipts[artifact_id] = (
            receipt, digest, art.version, tuple(current_gate.reasons)
        )
        return receipt

    def package(self, artifact_id: str) -> Artifact:
        art = self._require(artifact_id)
        gate = self.approve(
            artifact_id, human=art.gates.human_approved, run_expert=False
        )
        if not gate.ok:
            stored = self._owner_receipts.get(artifact_id)
            if stored is None:
                raise PermissionError(f"cannot package: {gate.reasons}")
            receipt, digest, version, original_reasons = stored
            now = datetime.now(timezone.utc)
            validation_now = self.validate(artifact_id)
            action_valid = (
                receipt.action == "authorize_exception"
                and receipt.status == "OWNER_AUTHORIZED_EXCEPTION"
            ) or (
                receipt.action == "approve"
                and receipt.status == "OWNER_AUTHORIZED_DECISION"
                and validation_now.ok
            )
            if (
                not action_valid
                or receipt.target != art.id
                or receipt.scope != f"artifact:{art.id}:version:{art.version}:sha256:{art.calculate_digest()}"
                or receipt.expires_at <= now
                or digest != art.provenance.content_sha256
                or version != art.version
            ):
                raise PermissionError("owner exception is invalid, expired, or no longer matches artifact")
            art.gates.owner_exception_status = receipt.status
            art.gates.owner_exception_audit_hash = receipt.audit_hash
            art.gates.owner_exception_expires_at = receipt.expires_at.isoformat()
            art.gates.policy_notes = (
                "OWNER-AUTHORIZED DECISION; verification findings remain unchanged: "
                + "; ".join(original_reasons)
            )
        packaged = Artifact.from_dict(art.to_dict())
        packaged.version = art.version + 1
        packaged.recompute_digest()
        self._store[packaged.id] = packaged
        return packaged

    def get(self, artifact_id: str) -> Artifact | None:
        return self._store.get(artifact_id)

    def list(self) -> list[Artifact]:
        return list(self._store.values())

    def _require(self, artifact_id: str) -> Artifact:
        art = self._store.get(artifact_id)
        if art is None:
            raise KeyError(f"unknown artifact: {artifact_id}")
        return art
