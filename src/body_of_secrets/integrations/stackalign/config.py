from __future__ import annotations

from dataclasses import dataclass


@dataclass
class StackAlignConfig:
    """Optional StackAlign connection settings.

    No credentials are stored here. Secrets belong in the environment
    or a dedicated secret store — never in 5-Senses Memory.
    """

    enabled: bool = False
    base_url: str = "http://127.0.0.1:0"  # disabled by default
    timeout_sec: float = 30.0
    lab_mode_only: bool = True  # honor upstream: not for production mailboxes
    require_consent: bool = True
    allow_dispatch: bool = False  # dispatch stays off until explicit ops approval

    def ensure_safe(self) -> None:
        if not self.lab_mode_only:
            raise RuntimeError(
                "StackAlign production mailbox mode is forbidden by upstream SECURITY.md "
                "and by 5-Senses dual-brain policy"
            )
        if not self.enabled:
            raise RuntimeError("StackAlign integration is disabled")
