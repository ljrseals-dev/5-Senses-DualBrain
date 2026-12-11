"""Unit tests for Artifact Harness + StackAlign draft rail."""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running without install
ROOT = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(ROOT))

from body_of_secrets.integrations.harness import (  # noqa: E402
    Artifact,
    ArtifactHarness,
    ArtifactKind,
    Sensitivity,
)
from body_of_secrets.integrations.stackalign import (  # noqa: E402
    StackAlignClient,
    StackAlignConfig,
)


def test_draft_generate_and_gate():
    client = StackAlignClient(StackAlignConfig(enabled=False, lab_mode_only=True))
    draft = client.generate_campaign_copy(
        product="5-Senses",
        audience="indie operators",
        offer="classical control + optional generative lift",
    )
    art = client.draft_to_artifact(draft)
    harness = ArtifactHarness()
    harness.accept_draft(art)

    v = harness.validate(art.id)
    assert v.ok, v.reasons

    # without approval must fail package path
    a = harness.approve(art.id, human=False, run_expert=True)
    assert not a.ok

    a2 = harness.approve(art.id, human=True, run_expert=False)
    assert a2.ok, a2.reasons
    packaged = harness.package(art.id)
    assert packaged.version >= 2
    assert packaged.provenance.content_sha256


def test_forbidden_secret_blocked():
    harness = ArtifactHarness()
    art = Artifact(
        kind=ArtifactKind.CAMPAIGN_COPY,
        title="oops",
        body="contact us with api_key=sk-thisisnotrealbutmatches",
        sensitivity=Sensitivity.INTERNAL,
    )
    harness.accept_draft(art)
    v = harness.validate(art.id)
    assert not v.ok
    assert any("forbidden" in r for r in v.reasons)


def test_funnel_steps():
    client = StackAlignClient()
    steps = client.generate_funnel_steps(product="BODY OF SECRETS", goal="paid pilot", steps=4)
    assert len(steps) == 4
    harness = ArtifactHarness()
    for d in steps:
        art = client.draft_to_artifact(d)
        harness.accept_draft(art)
        assert harness.validate(art.id).ok


def test_dispatch_blocked_by_default():
    client = StackAlignClient(StackAlignConfig(enabled=True, lab_mode_only=True, allow_dispatch=False))
    draft = client.generate_campaign_copy(product="X", audience="Y", offer="Z")
    art = client.draft_to_artifact(draft)
    result = client.dispatch(art)
    assert result["ok"] is False
    assert result["error"] == "dispatch_disabled"


if __name__ == "__main__":
    test_draft_generate_and_gate()
    test_forbidden_secret_blocked()
    test_funnel_steps()
    test_dispatch_blocked_by_default()
    print("all tests passed")
