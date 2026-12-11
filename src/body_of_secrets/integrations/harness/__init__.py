"""Artifact Harness — gated pipeline from generative draft to approved artifact.

This package is a sidecar boundary. It does not import StackAlign or Canvi
internals. It does not write Expert rules. It never elevates truth status.
"""

from .artifact import Artifact, ArtifactKind, Sensitivity, TruthStatus
from .pipeline import ArtifactHarness, GateResult

__all__ = [
    "Artifact",
    "ArtifactKind",
    "Sensitivity",
    "TruthStatus",
    "ArtifactHarness",
    "GateResult",
]
