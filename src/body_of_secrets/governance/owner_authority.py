"""Explicit owner-authorized exceptions to AI decisions.

Authentication is injected by the host application. This module deliberately
contains no password, token, identity-provider, or network implementation.
The hash-chained audit file is tamper-evident, not WORM/immutable storage.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping


class OwnerAuthorityError(ValueError):
    """An owner override failed authentication, validation, or audit."""


UTC = timezone.utc
_AUTHENTICATOR = Callable[[str, Mapping[str, Any]], bool]


def _utc(value: datetime, field: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise OwnerAuthorityError(f"{field} must be timezone-aware")
    return value.astimezone(UTC)


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise OwnerAuthorityError("audit data must be canonical-JSON compatible") from exc


@dataclass(frozen=True)
class OwnerOverride:
    """A narrowly scoped, expiring owner decision; never a verification result."""

    owner_id: str
    action: str
    target: str
    scope: str
    reason: str
    risks: tuple[str, ...]
    original_ai_decision: Mapping[str, Any]
    supporting_evidence: tuple[str, ...]
    issued_at: datetime
    expires_at: datetime
    authentication_context: Mapping[str, Any]


@dataclass(frozen=True)
class OverrideReceipt:
    audit_sequence: int
    audit_hash: str
    owner_id: str
    action: str
    target: str
    scope: str
    expires_at: datetime
    status: str = "OWNER_AUTHORIZED_EXCEPTION"


class HashChainAuditLog:
    """Append-only JSONL hash chain with fsync and tamper detection.

    Deployments requiring strong immutability must additionally forward records
    to access-controlled/WORM storage. A local hash chain alone cannot prevent
    privileged filesystem rewrite or truncation.
    """

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def _read_verified(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, "0" * 64
        sequence, previous = 0, "0" * 64
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise OwnerAuthorityError("audit log unreadable; refusing override") from exc
        for line in lines:
            try:
                record = json.loads(line)
                supplied_hash = record.pop("record_hash")
                if record.get("sequence") != sequence + 1 or record.get("previous_hash") != previous:
                    raise ValueError("broken sequence or chain")
                expected = hashlib.sha256(_canonical(record)).hexdigest()
                if not isinstance(supplied_hash, str) or supplied_hash != expected:
                    raise ValueError("record hash mismatch")
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                raise OwnerAuthorityError("audit chain invalid; refusing override") from exc
            sequence += 1
            previous = supplied_hash
        return sequence, previous

    def append(self, event: Mapping[str, Any]) -> tuple[int, str]:
        sequence, previous = self._read_verified()
        record = dict(event)
        record["sequence"] = sequence + 1
        record["previous_hash"] = previous
        digest = hashlib.sha256(_canonical(record)).hexdigest()
        record["record_hash"] = digest
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # O_APPEND prevents accidental overwrite; filesystem permissions and
        # external WORM forwarding are still required against privileged tampering.
        try:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            dir_fd = os.open(self.path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise OwnerAuthorityError("could not durably append owner audit record") from exc
        return sequence + 1, digest


class OwnerAuthority:
    """Authorize explicit owner overrides after host-provided authentication."""

    ALLOWED_ACTIONS = frozenset({
        "approve", "reject", "suspend", "resume", "revoke", "authorize_exception",
    })

    def __init__(
        self,
        designated_owner_id: str,
        authenticator: _AUTHENTICATOR,
        audit_log: HashChainAuditLog,
        *,
        max_override_duration: timedelta = timedelta(hours=24),
        clock: Callable[[], datetime] | None = None,
    ):
        if not designated_owner_id or not callable(authenticator):
            raise OwnerAuthorityError("owner identity and authentication provider are required")
        if max_override_duration <= timedelta(0):
            raise OwnerAuthorityError("maximum override duration must be positive")
        self.designated_owner_id = designated_owner_id
        self.authenticator = authenticator
        self.audit_log = audit_log
        self.max_override_duration = max_override_duration
        self.clock = clock or (lambda: datetime.now(UTC))

    def authorize(self, override: OwnerOverride) -> OverrideReceipt:
        now = _utc(self.clock(), "clock")
        issued = _utc(override.issued_at, "issued_at")
        expires = _utc(override.expires_at, "expires_at")
        if override.owner_id != self.designated_owner_id:
            raise OwnerAuthorityError("override owner does not match designated owner")
        if not self.authenticator(override.owner_id, override.authentication_context):
            raise OwnerAuthorityError("owner authentication failed")
        if override.action not in self.ALLOWED_ACTIONS:
            raise OwnerAuthorityError("unsupported owner action")
        for field, value in (
            ("target", override.target), ("scope", override.scope), ("reason", override.reason),
        ):
            if not isinstance(value, str) or not value.strip():
                raise OwnerAuthorityError(f"{field} must be a non-empty string")
        if not override.risks or any(not isinstance(r, str) or not r.strip() for r in override.risks):
            raise OwnerAuthorityError("security, privacy, legal and operational risks must be identified")
        risk_text = " ".join(override.risks).casefold()
        missing_risk_domains = [
            domain for domain in ("security", "privacy", "legal", "operational")
            if domain not in risk_text
        ]
        if missing_risk_domains:
            raise OwnerAuthorityError(
                "risk assessment must address: " + ", ".join(missing_risk_domains)
            )
        if not isinstance(override.original_ai_decision, Mapping):
            raise OwnerAuthorityError("original AI decision must be preserved as structured evidence")
        if not override.supporting_evidence or any(
            not isinstance(item, str) or not item.strip() for item in override.supporting_evidence
        ):
            raise OwnerAuthorityError("supporting evidence references are required")
        if issued > now or expires <= now or expires <= issued:
            raise OwnerAuthorityError("override issue/expiry window is invalid")
        if expires - issued > self.max_override_duration:
            raise OwnerAuthorityError("override exceeds maximum authorized duration")

        # The record is written before a receipt is returned. The caller must
        # execute only after receiving this receipt and must preserve failed checks.
        event = {
            "event_type": "owner_override_authorized",
            "owner_id": override.owner_id,
            "action": override.action,
            "target": override.target,
            "scope": override.scope,
            "reason": override.reason,
            "risks": list(override.risks),
            "original_ai_decision": dict(override.original_ai_decision),
            "supporting_evidence": list(override.supporting_evidence),
            "issued_at": issued.isoformat(),
            "authorized_at": now.isoformat(),
            "expires_at": expires.isoformat(),
            "verification_status": "NOT_CHANGED_BY_OVERRIDE",
        }
        sequence, digest = self.audit_log.append(event)
        status = (
            "OWNER_AUTHORIZED_EXCEPTION"
            if override.action == "authorize_exception"
            else "OWNER_AUTHORIZED_DECISION"
        )
        return OverrideReceipt(
            sequence, digest, override.owner_id, override.action,
            override.target, override.scope, expires, status,
        )
