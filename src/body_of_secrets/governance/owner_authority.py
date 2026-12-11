"""Explicit owner-authorized exceptions to AI decisions.

Authentication is injected by the host application. This module deliberately
contains no password, token, identity-provider, or network implementation.
The hash-chained audit file is tamper-evident, not WORM/immutable storage.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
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
    delegation_expires_at: datetime | None = None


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

    def verified_records(self) -> list[dict[str, Any]]:
        """Return all records only after validating the complete hash chain."""
        if not self.path.exists():
            return []
        sequence, previous = 0, "0" * 64
        verified: list[dict[str, Any]] = []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise OwnerAuthorityError("audit log unreadable; refusing override") from exc
        for line in lines:
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("record must be an object")
                supplied_hash = record.pop("record_hash")
                if record.get("sequence") != sequence + 1 or record.get("previous_hash") != previous:
                    raise ValueError("broken sequence or chain")
                expected = hashlib.sha256(_canonical(record)).hexdigest()
                if not isinstance(supplied_hash, str) or supplied_hash != expected:
                    raise ValueError("record hash mismatch")
            except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
                raise OwnerAuthorityError("audit chain invalid; refusing override") from exc
            verified.append({**record, "record_hash": supplied_hash})
            sequence += 1
            previous = supplied_hash
        return verified

    def _read_verified(self) -> tuple[int, str]:
        records = self.verified_records()
        if not records:
            return 0, "0" * 64
        return len(records), str(records[-1]["record_hash"])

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
        "grant", "approve", "reject", "suspend", "resume", "revoke", "authorize_exception",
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
        delegation_expiry = (
            _utc(override.delegation_expires_at, "delegation_expires_at")
            if override.delegation_expires_at is not None else None
        )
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
        if delegation_expiry is not None:
            event["delegation_expires_at"] = delegation_expiry.isoformat()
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


@dataclass(frozen=True)
class DelegationRecord:
    """Current state of one explicitly scoped delegated permission."""

    delegation_id: str
    delegate_id: str
    permission: str
    scope: str
    granted_at: datetime
    expires_at: datetime
    status: str
    last_audit_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "delegation_id": self.delegation_id,
            "delegate_id": self.delegate_id,
            "permission": self.permission,
            "scope": self.scope,
            "granted_at": self.granted_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "status": self.status,
            "last_audit_hash": self.last_audit_hash,
        }


class DelegationRegistry:
    """Persist and enforce owner-controlled grant/suspend/resume/revoke state.

    Every state transition requires a matching authenticated OwnerOverride.
    The registry is a local reference implementation; callers must still check
    is_allowed() at each tool/agent execution boundary.
    """

    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"

    def __init__(
        self,
        authority: OwnerAuthority,
        state_path: str | os.PathLike[str],
        *,
        clock: Callable[[], datetime] | None = None,
    ):
        self.authority = authority
        self.state_path = Path(state_path)
        self.clock = clock or (lambda: datetime.now(UTC))
        self._records = self._load()

    def _load(self) -> dict[str, DelegationRecord]:
        audit_records = self.authority.audit_log.verified_records()
        history: dict[str, list[dict[str, Any]]] = {}
        for event in audit_records:
            target = event.get("target", "")
            action = event.get("action")
            if (
                event.get("event_type") == "owner_override_authorized"
                and isinstance(target, str)
                and target.startswith("delegation:")
                and action in {"grant", "suspend", "resume", "revoke"}
            ):
                delegation_id = target.split(":", 1)[1]
                history.setdefault(delegation_id, []).append(event)

        if not self.state_path.exists():
            if history:
                raise OwnerAuthorityError("delegation state missing despite audit history; refusing permissions")
            return {}
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or set(raw) != set(history):
                raise ValueError("state does not match delegation audit history")
            records: dict[str, DelegationRecord] = {}
            expected_status = {
                "grant": self.ACTIVE,
                "suspend": self.SUSPENDED,
                "resume": self.ACTIVE,
                "revoke": self.REVOKED,
            }
            for key, item in raw.items():
                if not isinstance(item, dict) or item.get("delegation_id") != key:
                    raise ValueError("invalid delegation record")
                events = history[key]
                state = None
                first_grant = None
                for event in events:
                    action = event["action"]
                    if action == "grant" and state is None:
                        state = self.ACTIVE
                        first_grant = event
                    elif action == "suspend" and state == self.ACTIVE:
                        state = self.SUSPENDED
                    elif action == "resume" and state == self.SUSPENDED:
                        state = self.ACTIVE
                    elif action == "revoke" and state in {self.ACTIVE, self.SUSPENDED}:
                        state = self.REVOKED
                    else:
                        raise ValueError("invalid delegation audit transition")
                latest = events[-1]
                expected_target, expected_scope = self._target_scope(
                    key, item["delegate_id"], item["permission"], item["scope"]
                )
                record = DelegationRecord(
                    delegation_id=key,
                    delegate_id=item["delegate_id"],
                    permission=item["permission"],
                    scope=item["scope"],
                    granted_at=datetime.fromisoformat(item["granted_at"]),
                    expires_at=datetime.fromisoformat(item["expires_at"]),
                    status=item["status"],
                    last_audit_hash=item["last_audit_hash"],
                )
                if (
                    latest.get("target") != expected_target
                    or latest.get("scope") != expected_scope
                    or latest.get("record_hash") != record.last_audit_hash
                    or record.status != state
                    or record.status != expected_status[latest["action"]]
                    or first_grant is None
                    or record.granted_at.isoformat() != first_grant.get("authorized_at")
                    or record.expires_at.isoformat() != first_grant.get("delegation_expires_at")
                ):
                    raise ValueError("delegation state differs from verified owner audit")
                records[key] = record
            return records
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise OwnerAuthorityError("delegation state invalid; refusing permissions") from exc

    def _save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            key: record.to_dict()
            for key, record in sorted(self._records.items())
        }
        data = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
        fd, temporary = tempfile.mkstemp(prefix=".delegations-", dir=str(self.state_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.state_path)
            dir_fd = os.open(self.state_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise OwnerAuthorityError("could not persist delegation state; refusing operation") from exc

    @staticmethod
    def _target_scope(
        delegation_id: str, delegate_id: str, permission: str, scope: str
    ) -> tuple[str, str]:
        return (
            f"delegation:{delegation_id}",
            f"delegate:{delegate_id}|permission:{permission}|scope:{scope}",
        )

    def grant(
        self,
        *,
        delegation_id: str,
        delegate_id: str,
        permission: str,
        scope: str,
        delegation_expires_at: datetime,
        authorization: OwnerOverride,
    ) -> DelegationRecord:
        now = _utc(self.clock(), "clock")
        expires = _utc(delegation_expires_at, "delegation_expires_at")
        if not all(isinstance(v, str) and v.strip() for v in (
            delegation_id, delegate_id, permission, scope
        )):
            raise OwnerAuthorityError("delegation identity, permission and scope are required")
        if delegation_id in self._records:
            raise OwnerAuthorityError("delegation ID already exists; revoked IDs cannot be reused")
        if expires <= now:
            raise OwnerAuthorityError("delegation expiry must be in the future")
        if authorization.delegation_expires_at is None or _utc(
            authorization.delegation_expires_at, "delegation_expires_at"
        ) != expires:
            raise OwnerAuthorityError("owner grant authorization must bind the delegation expiry")
        target, expected_scope = self._target_scope(
            delegation_id, delegate_id, permission, scope
        )
        if authorization.action != "grant" or authorization.target != target or authorization.scope != expected_scope:
            raise OwnerAuthorityError("owner grant authorization does not match requested delegation")
        receipt = self.authority.authorize(authorization)
        record = DelegationRecord(
            delegation_id, delegate_id, permission, scope, now, expires,
            self.ACTIVE, receipt.audit_hash,
        )
        self._records[delegation_id] = record
        try:
            self._save()
        except OwnerAuthorityError:
            self._records.pop(delegation_id, None)
            raise
        return record

    def _transition(
        self, delegation_id: str, action: str, authorization: OwnerOverride
    ) -> DelegationRecord:
        record = self._records.get(delegation_id)
        if record is None:
            raise OwnerAuthorityError("unknown delegation")
        allowed = {
            "suspend": {self.ACTIVE},
            "resume": {self.SUSPENDED},
            "revoke": {self.ACTIVE, self.SUSPENDED},
        }
        if action not in allowed or record.status not in allowed[action]:
            raise OwnerAuthorityError("invalid delegation state transition")
        target, expected_scope = self._target_scope(
            record.delegation_id, record.delegate_id, record.permission, record.scope
        )
        if (
            authorization.action != action
            or authorization.target != target
            or authorization.scope != expected_scope
        ):
            raise OwnerAuthorityError("owner authorization does not match delegation transition")
        receipt = self.authority.authorize(authorization)
        status = {
            "suspend": self.SUSPENDED,
            "resume": self.ACTIVE,
            "revoke": self.REVOKED,
        }[action]
        updated = DelegationRecord(
            record.delegation_id, record.delegate_id, record.permission,
            record.scope, record.granted_at, record.expires_at, status,
            receipt.audit_hash,
        )
        self._records[delegation_id] = updated
        try:
            self._save()
        except OwnerAuthorityError:
            self._records[delegation_id] = record
            raise
        return updated

    def suspend(self, delegation_id: str, authorization: OwnerOverride) -> DelegationRecord:
        return self._transition(delegation_id, "suspend", authorization)

    def resume(self, delegation_id: str, authorization: OwnerOverride) -> DelegationRecord:
        return self._transition(delegation_id, "resume", authorization)

    def revoke(self, delegation_id: str, authorization: OwnerOverride) -> DelegationRecord:
        return self._transition(delegation_id, "revoke", authorization)

    def is_allowed(self, delegation_id: str, *, at: datetime | None = None) -> bool:
        record = self._records.get(delegation_id)
        if record is None or record.status != self.ACTIVE:
            return False
        now = _utc(at or self.clock(), "at")
        return now < record.expires_at

    def get(self, delegation_id: str) -> DelegationRecord | None:
        return self._records.get(delegation_id)

    def list(self) -> list[DelegationRecord]:
        return list(self._records.values())
