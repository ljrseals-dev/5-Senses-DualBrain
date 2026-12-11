"""StackAlign Email — optional marketing / communication tool rail.

Brain-L lives here as a *tool*, not as a second authority.
All generative output must enter the Artifact Harness before use.
"""

from .config import StackAlignConfig
from .client import StackAlignClient, MarketingDraft

__all__ = ["StackAlignConfig", "StackAlignClient", "MarketingDraft"]
