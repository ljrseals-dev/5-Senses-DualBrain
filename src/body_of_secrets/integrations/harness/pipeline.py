from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from .artifact import Artifact, Sensitivity


# Patterns that must never appear in outbound marketing artifacts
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
    """Gated pipeline: draft → validate → approve → package.

    Brain-L / StackAlign may only feed *drafts* into this harness.
    Brain-C (5-Senses Expert / human) controls approval.
    """

    def __init__(
        self,
        *,
        allow_restricted: bool = False,
        expert_checker: Callable[[Artifact], bool] | None = None,
    ) -> None:
        self.allow_restricted = allow_restricted
        self.expert_checker = expert_checker
        self._store: dict[str, Artifact] = {}

    # ----- stage 1: accept draft -----
    def accept_draft(self, artifact: Artifact) -> Artifact:
        artifact.recompute_digest()
        artifact.gates.human_approved = False
        artifact.gates.expert_ok = False
        self._store[artifact.id] = artifact
        return artifact

    # ----- stage 2: validate -----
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

        # Digest integrity
        expected = art.provenance.content_sha256
        actual = art.recompute_digest()
        if expected and expected != actual:
            result.reject("content digest mismatch")

        return result

    # ----- stage 3: approve -----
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
            # No expert hooked — do not auto-pass
            art.gates.expert_ok = False

        if human:
            art.gates.human_approved = True

        if not (art.gates.human_approved or art.gates.expert_ok):
            result.reject("requires human_approved or expert_ok")

        return result

    # ----- stage 4: package (immutable snapshot) -----
    def package(self, artifact_id: str) -> Artifact:
        art = self._require(artifact_id)
        gate = self.approve(artifact_id, human=art.gates.human_approved, run_expert=False)
        if not gate.ok and not (art.gates.human_approved or art.gates.expert_ok):
            raise PermissionError(f"cannot package: {gate.reasons}")
        # bump version for packaged form
        packaged = Artifact.from_dict(art.to_dict())
        packaged.version = art.version + 1
        packaged.recompute_digest()
        self._store[packaged.id] = packaged
        return packaged

    # ----- queries -----
    def get(self, artifact_id: str) -> Artifact | None:
        return self._store.get(artifact_id)

    def list(self) -> list[Artifact]:
        return list(self._store.values())

    def _require(self, artifact_id: str) -> Artifact:
        art = self._store.get(artifact_id)
        if art is None:
            raise KeyError(f"unknown artifact: {artifact_id}")
        return art
