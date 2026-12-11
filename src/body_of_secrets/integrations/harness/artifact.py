from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class ArtifactKind(str, Enum):
    CAMPAIGN_COPY = "campaign_copy"
    FUNNEL_STEP = "funnel_step"
    SUBJECT_LINE = "subject_line"
    LANDING_OUTLINE = "landing_outline"
    STATUS_REPORT = "status_report"
    OTHER = "other"


class Sensitivity(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    RESTRICTED = "restricted"


class TruthStatus(str, Enum):
    """Harness never elevates beyond observed-unverified on its own."""

    OBSERVED_UNVERIFIED = "observed-unverified"


@dataclass
class Provenance:
    generator: str  # stackalign | provider:name | human
    model_or_tool: str = ""
    source_commit: str = ""
    created_at: int = field(default_factory=lambda: int(time.time()))
    content_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Gates:
    expert_ok: bool = False
    consent_required: bool = True
    human_approved: bool = False
    policy_notes: str = ""
    owner_exception_status: str = ""
    owner_exception_audit_hash: str = ""
    owner_exception_expires_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Artifact:
    kind: ArtifactKind
    title: str
    body: str
    sensitivity: Sensitivity = Sensitivity.INTERNAL
    truth_status: TruthStatus = TruthStatus.OBSERVED_UNVERIFIED
    provenance: Provenance = field(default_factory=lambda: Provenance(generator="human"))
    gates: Gates = field(default_factory=Gates)
    version: int = 1
    id: str = field(default_factory=lambda: f"art_{uuid.uuid4().hex[:12]}")

    def calculate_digest(self) -> str:
        """Calculate content identity without mutating stored provenance."""
        payload = f"{self.kind.value}|{self.title}|{self.body}|{self.version}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def recompute_digest(self) -> str:
        """Refresh provenance digest when creating or intentionally revising a draft."""
        digest = self.calculate_digest()
        self.provenance.content_sha256 = digest
        return digest

    def to_dict(self) -> dict[str, Any]:
        self.recompute_digest()
        return {
            "id": self.id,
            "kind": self.kind.value,
            "title": self.title,
            "body": self.body,
            "sensitivity": self.sensitivity.value,
            "truth_status": self.truth_status.value,
            "provenance": self.provenance.to_dict(),
            "gates": self.gates.to_dict(),
            "version": self.version,
        }

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Artifact":
        prov = data.get("provenance") or {}
        gates = data.get("gates") or {}
        art = Artifact(
            id=data.get("id") or f"art_{uuid.uuid4().hex[:12]}",
            kind=ArtifactKind(data.get("kind", "other")),
            title=data.get("title", ""),
            body=data.get("body", ""),
            sensitivity=Sensitivity(data.get("sensitivity", "internal")),
            truth_status=TruthStatus.OBSERVED_UNVERIFIED,
            provenance=Provenance(
                generator=prov.get("generator", "human"),
                model_or_tool=prov.get("model_or_tool", ""),
                source_commit=prov.get("source_commit", ""),
                created_at=int(prov.get("created_at") or time.time()),
                content_sha256=prov.get("content_sha256", ""),
            ),
            gates=Gates(
                expert_ok=bool(gates.get("expert_ok", False)),
                consent_required=bool(gates.get("consent_required", True)),
                human_approved=bool(gates.get("human_approved", False)),
                policy_notes=str(gates.get("policy_notes", "")),
                owner_exception_status=str(gates.get("owner_exception_status", "")),
                owner_exception_audit_hash=str(gates.get("owner_exception_audit_hash", "")),
                owner_exception_expires_at=str(gates.get("owner_exception_expires_at", "")),
            ),
            version=int(data.get("version", 1)),
        )
        if not art.provenance.content_sha256:
            art.recompute_digest()
        return art
