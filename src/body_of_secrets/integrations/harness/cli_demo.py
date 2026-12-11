#!/usr/bin/env python3
"""Demo: Brain-L draft → Harness gates → packaged artifact (no dispatch)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from body_of_secrets.integrations.stackalign import StackAlignClient, StackAlignConfig
from body_of_secrets.integrations.harness import ArtifactHarness


def main() -> int:
    p = argparse.ArgumentParser(description="5-Senses dual-brain marketing demo")
    p.add_argument("--product", default="5-Senses BODY OF SECRETS")
    p.add_argument("--audience", default="builders who want classical AI + revenue rails")
    p.add_argument("--offer", default="gated pilot with provenance")
    p.add_argument("--approve", action="store_true", help="human-approve after validate")
    p.add_argument("--funnel", action="store_true", help="emit funnel steps instead of copy")
    args = p.parse_args()

    client = StackAlignClient(StackAlignConfig(enabled=False, lab_mode_only=True))
    harness = ArtifactHarness()

    if args.funnel:
        drafts = client.generate_funnel_steps(product=args.product, goal=args.offer, steps=4)
    else:
        drafts = [client.generate_campaign_copy(
            product=args.product, audience=args.audience, offer=args.offer
        )]

    out = []
    for d in drafts:
        art = client.draft_to_artifact(d)
        harness.accept_draft(art)
        v = harness.validate(art.id)
        if not v.ok:
            out.append({"id": art.id, "ok": False, "reasons": v.reasons})
            continue
        if args.approve:
            harness.approve(art.id, human=True, run_expert=False)
            packaged = harness.package(art.id)
            out.append(packaged.to_dict())
        else:
            data = art.to_dict()
            data["gate"] = "validated_not_approved"
            out.append(data)

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
