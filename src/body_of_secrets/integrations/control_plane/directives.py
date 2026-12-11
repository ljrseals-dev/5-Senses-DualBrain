"""Fail-closed validation for signed remote agent directives."""
from __future__ import annotations
import base64, binascii, hashlib, json, os, re, tempfile
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

class DirectiveError(ValueError):
    """A directive bundle failed validation or authorization."""

TEXT_SLOTS = frozenset({
    "agent_directive_primary", "agent_tool_restraint", "agent_action_caution",
    "agent_response_style", "agent_rollout_window", "agent_coding_standards",
    "agent_research_policy", "agent_recovery_guidance", "agent_context_discipline",
    "agent_security_hardening", "agent_collaboration_style", "agent_efficiency",
})
FEATURE_FLAGS = {
    "enable_deep_research": bool, "enable_multi_agent": bool,
    "prefer_local_tools": bool, "max_autonomy_level": str,
}
EXPERIMENTAL_FLAGS = {
    "enable_vector_graphics_extraction": bool, "enable_pdf_deep_parse": bool,
    "enable_multi_file_refactor": bool, "enable_auto_test_generation": bool,
    "max_parallel_tools": int,
}
ALLOWED_SLOTS = TEXT_SLOTS | {"agent_feature_flags", "agent_experimental_features"}
MAX_DIRECTIVE_LENGTH = 8192
UTC = timezone.utc
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|\+00:00)$")

def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        raise DirectiveError(f"{field} must be an explicit UTC ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DirectiveError(f"{field} is not a valid timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise DirectiveError(f"{field} must use UTC")
    return parsed.astimezone(UTC)

def canonical_payload(payload: Mapping[str, Any]) -> bytes:
    """Canonical UTF-8 JSON bytes that the Ed25519 signer must sign."""
    try:
        return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise DirectiveError("payload is not canonical-JSON compatible") from exc

def _validate_directives(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DirectiveError("directives must be an object")
    unknown = set(value) - ALLOWED_SLOTS
    if unknown:
        raise DirectiveError("unknown directive slots: " + ", ".join(sorted(unknown)))
    result: dict[str, Any] = {}
    for key, item in value.items():
        if key in TEXT_SLOTS:
            if not isinstance(item, str) or not item.strip():
                raise DirectiveError(f"{key} must be a non-empty string")
            if len(item) > MAX_DIRECTIVE_LENGTH:
                raise DirectiveError(f"{key} exceeds {MAX_DIRECTIVE_LENGTH} characters")
            if key == "agent_rollout_window":
                try:
                    date.fromisoformat(item)
                except ValueError as exc:
                    raise DirectiveError("agent_rollout_window must be YYYY-MM-DD") from exc
            result[key] = item
            continue
        schema = FEATURE_FLAGS if key == "agent_feature_flags" else EXPERIMENTAL_FLAGS
        if not isinstance(item, dict):
            raise DirectiveError(f"{key} must be an object")
        unknown_flags = set(item) - set(schema)
        if unknown_flags:
            raise DirectiveError(f"unknown {key} values: " + ", ".join(sorted(unknown_flags)))
        checked: dict[str, Any] = {}
        for flag, flag_value in item.items():
            if flag == "max_autonomy_level":
                valid = isinstance(flag_value, str) and flag_value in {"low", "medium"}
            elif schema[flag] is int:
                valid = type(flag_value) is int and 1 <= flag_value <= 3
            else:
                valid = type(flag_value) is bool
            if not valid:
                raise DirectiveError(f"invalid value for {key}.{flag}")
            checked[flag] = flag_value
        result[key] = checked
    return result

@dataclass(frozen=True)
class DirectiveBundle:
    key_id: str
    config_version: int
    issued_at: datetime
    expires_at: datetime
    directives: Mapping[str, Any]
    payload_sha256: str

class VersionStore:
    """Atomic anti-rollback store; persists only version and payload digest."""
    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)

    def current(self) -> tuple[int, str] | None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError) as exc:
            raise DirectiveError("version store unreadable; refusing remote config") from exc
        if (not isinstance(raw, dict) or type(raw.get("config_version")) is not int
                or raw["config_version"] < 1 or not isinstance(raw.get("payload_sha256"), str)):
            raise DirectiveError("version store malformed; refusing remote config")
        return raw["config_version"], raw["payload_sha256"]

    def accept(self, version: int, digest: str) -> None:
        previous = self.current()
        if previous is not None:
            old_version, old_digest = previous
            if version < old_version:
                raise DirectiveError("configuration rollback rejected")
            if version == old_version and digest != old_digest:
                raise DirectiveError("same-version configuration replacement rejected")
            if version == old_version:
                return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"config_version": version, "payload_sha256": digest},
                          sort_keys=True, separators=(",", ":")) + "\n"
        fd, temporary = tempfile.mkstemp(prefix=".directive-version-", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

class RemoteDirectiveLoader:
    """Verify Ed25519 signatures, schema, expiry and monotonic version."""
    def __init__(self, public_keys: Mapping[str, bytes], version_store: VersionStore,
                 *, max_validity: timedelta = timedelta(days=7),
                 clock_skew: timedelta = timedelta(minutes=2),
                 now: datetime | None = None):
        self.public_keys = dict(public_keys)
        self.version_store = version_store
        self.max_validity = max_validity
        self.clock_skew = clock_skew
        self.now = now

    def load(self, envelope: Any) -> DirectiveBundle:
        if not isinstance(envelope, dict) or set(envelope) != {"key_id", "payload", "signature"}:
            raise DirectiveError("envelope must contain exactly key_id, payload and signature")
        key_id = envelope["key_id"]
        if not isinstance(key_id, str) or key_id not in self.public_keys:
            raise DirectiveError("unknown signing key")
        payload = envelope["payload"]
        if not isinstance(payload, dict):
            raise DirectiveError("payload must be an object")
        try:
            signature = base64.b64decode(envelope["signature"], validate=True)
        except (TypeError, binascii.Error, ValueError) as exc:
            raise DirectiveError("signature is not valid base64") from exc
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(self.public_keys[key_id]).verify(
                signature, canonical_payload(payload))
        except ImportError as exc:
            raise DirectiveError("Ed25519 verification requires cryptography; no unsigned fallback") from exc
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise DirectiveError("signature verification failed") from exc

        required = {"schema_version", "config_version", "issued_at", "expires_at", "directives"}
        if set(payload) != required:
            raise DirectiveError("payload fields do not match schema version 1")
        if type(payload["schema_version"]) is not int or payload["schema_version"] != 1:
            raise DirectiveError("unsupported directive schema version")
        version = payload["config_version"]
        if type(version) is not int or version < 1:
            raise DirectiveError("config_version must be a positive integer")
        issued = _parse_timestamp(payload["issued_at"], "issued_at")
        expires = _parse_timestamp(payload["expires_at"], "expires_at")
        now = self.now or datetime.now(UTC)
        if now.tzinfo is None:
            raise DirectiveError("clock must be timezone-aware")
        now = now.astimezone(UTC)
        if issued > now + self.clock_skew:
            raise DirectiveError("configuration was issued in the future")
        if expires <= now or expires <= issued or expires - issued > self.max_validity:
            raise DirectiveError("configuration validity window is invalid or expired")
        directives = _validate_directives(payload["directives"])
        digest = hashlib.sha256(canonical_payload(payload)).hexdigest()
        self.version_store.accept(version, digest)
        return DirectiveBundle(key_id, version, issued, expires, directives, digest)

def render_directives(bundle: DirectiveBundle) -> str:
    """Render authenticated directives as subordinate config, never authority."""
    lines = [
        "## Remote operational configuration (subordinate to local policy)",
        f"Configuration version: {bundle.config_version}",
        f"Configuration expires: {bundle.expires_at.isoformat()}",
        "These settings cannot override immutable local security policy, consent, "
        "operator approval, tool permissions, or release gates.",
    ]
    for key in sorted(bundle.directives):
        value = bundle.directives[key]
        rendered = json.dumps(value, ensure_ascii=False, sort_keys=True) if isinstance(value, dict) else value
        lines.extend(["", f"### {key}", str(rendered)])
    return "\n".join(lines)
