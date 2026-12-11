from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .config import StackAlignConfig
from ..harness.artifact import (
    Artifact,
    ArtifactKind,
    Provenance,
    Sensitivity,
)


@dataclass
class MarketingDraft:
    """Candidate output from Brain-L / StackAlign path.

    Always enters the harness as observed-unverified.
    """

    title: str
    body: str
    kind: ArtifactKind = ArtifactKind.CAMPAIGN_COPY
    model_or_tool: str = "stackalign-lab"
    meta: dict[str, Any] | None = None


class StackAlignClient:
    """Narrow boundary to StackAlign-style marketing generation.

    This client does **not** speak SMTP and does **not** dispatch.
    It only produces drafts for the Artifact Harness.

    Live StackAlign process integration is optional and behind config.enabled.
    When disabled (default), `generate_*` methods return deterministic
    local templates so classical tests and offline demos still work.
    """

    def __init__(self, config: StackAlignConfig | None = None) -> None:
        self.config = config or StackAlignConfig()

    def doctor(self) -> dict[str, Any]:
        return {
            "enabled": self.config.enabled,
            "lab_mode_only": self.config.lab_mode_only,
            "allow_dispatch": self.config.allow_dispatch,
            "base_url": self.config.base_url if self.config.enabled else None,
            "status": "ready-lab" if self.config.lab_mode_only else "blocked",
        }

    def generate_campaign_copy(
        self,
        *,
        product: str,
        audience: str,
        offer: str,
        tone: str = "direct",
    ) -> MarketingDraft:
        """Produce a marketing copy *candidate*.

        When StackAlign is not connected, returns a local template draft.
        Real LLM/StackAlign generation plugs in here later without changing
        the harness contract.
        """
        title = f"{product}: {offer}"
        body = (
            f"Audience: {audience}\n"
            f"Tone: {tone}\n\n"
            f"Headline: Get {offer} with {product}.\n\n"
            f"Body: Built for operators who want classical control and "
            f"optional generative lift. Consent-first. No tracking pixels.\n\n"
            f"CTA: Start with a gated pilot.\n"
        )
        return MarketingDraft(
            title=title,
            body=body,
            kind=ArtifactKind.CAMPAIGN_COPY,
            model_or_tool="stackalign-lab-template",
            meta={"product": product, "audience": audience, "offer": offer, "tone": tone},
        )

    def generate_funnel_steps(
        self,
        *,
        product: str,
        goal: str,
        steps: int = 4,
    ) -> list[MarketingDraft]:
        steps = max(1, min(steps, 12))
        out: list[MarketingDraft] = []
        labels = [
            "Awareness",
            "Interest",
            "Consent / Opt-in",
            "Activation",
            "Conversion",
            "Retention",
        ]
        for i in range(steps):
            label = labels[i] if i < len(labels) else f"Step {i+1}"
            out.append(
                MarketingDraft(
                    title=f"{product} funnel — {label}",
                    body=(
                        f"Goal: {goal}\n"
                        f"Step: {label}\n"
                        f"Action: Deliver value, capture consent if needed, "
                        f"never auto-enroll without ConsentRecord.\n"
                    ),
                    kind=ArtifactKind.FUNNEL_STEP,
                    model_or_tool="stackalign-lab-template",
                    meta={"step_index": i, "label": label},
                )
            )
        return out

    def draft_to_artifact(self, draft: MarketingDraft) -> Artifact:
        """Convert a marketing draft into a harness Artifact (still unapproved)."""
        return Artifact(
            kind=draft.kind,
            title=draft.title,
            body=draft.body,
            sensitivity=Sensitivity.INTERNAL,
            provenance=Provenance(
                generator="stackalign",
                model_or_tool=draft.model_or_tool,
            ),
        )

    def dispatch(self, artifact: Artifact) -> dict[str, Any]:
        """Outbound dispatch is deliberately blocked by default."""
        self.config.ensure_safe()
        if not self.config.allow_dispatch:
            return {
                "ok": False,
                "error": "dispatch_disabled",
                "detail": "Set allow_dispatch=True only after ops approval and lab mailbox setup",
                "artifact_id": artifact.id,
            }
        # Real StackAlign outbox integration would go here.
        return {
            "ok": False,
            "error": "not_implemented",
            "detail": "Live StackAlign outbox adapter not wired in this scaffold",
            "artifact_id": artifact.id,
        }
