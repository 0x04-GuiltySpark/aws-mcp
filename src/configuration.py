"""Settings and the AWS accounts received from the admin service."""

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from src.security import Redactor
from src.transfer import InvalidResponse, VaultClient

SERVICE = "aws-mcp"
ENV_PREFIX = "AWS_MCP"
SCHEMA_VERSION = 1
SOURCE_TYPE = "iam_static_key"
PROFILE_TYPE = "assume_role"
NAME_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,80}")
EXPORT_DIR = Path("/tmp/aws-mcp")
EXPORT_MAX_BYTES_CEILING = 4 * 1024**3
EXPORT_TOTAL_MAX_BYTES_CEILING = 16 * 1024**3
EXPORT_MAX_FILES_CEILING = 1000
EXPORT_RETENTION_CEILING = 2592000
INSECURE_TLS_WARNING = (
    "WARNING: verify=False disables TLS certificate verification for this request. "
    "This is not recommended and could expose AWS requests and responses to interception. "
    "Use it only with explicit operator approval covering this request; "
    "operator_approved=True acknowledges that approval and does not grant it. "
    "Return to verify=True for subsequent requests unless the approved exception applies again."
)


class ServiceError(Exception):
    def __init__(self, code: str, message: str, **details):
        super().__init__(message)
        self.code = code
        self.details = details


def parse_bool(raw: str | None = None, *, env_var: str, default: bool = True) -> bool:
    value = os.environ.get(env_var, "") if raw is None else raw
    value = value.strip().lower()
    if not value:
        return default
    if value == "true":
        return True
    if value == "false":
        return False
    raise ValueError(f"{env_var} must be 'true' or 'false'.")


def parse_client_export_dir(raw: str | None = None) -> Path:
    env_var = "AWS_MCP_CLIENT_EXPORT_DIR"
    value = (os.environ.get(env_var, "") if raw is None else raw).strip()
    if not value:
        return EXPORT_DIR
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{env_var} must be an absolute path without '..'.")
    return path


@dataclass(frozen=True)
class Settings:
    max_sessions: int = 10
    session_idle_timeout: int = 3600
    query_max_results: int = 500
    response_max_bytes: int = 1024 * 1024
    request_timeout: int = 30
    max_concurrency: int = 4
    batch_max_calls: int = 20
    enable_file_export: bool = True
    export_dir: Path = EXPORT_DIR
    client_export_dir: Path = EXPORT_DIR
    export_retention: int = 86400
    export_max_bytes: int = 256 * 1024**2
    export_total_max_bytes: int = 4 * 1024**3
    export_max_files: int = 64

    @classmethod
    def from_env(cls):
        defaults = cls()
        values = {}
        ceilings = {
            "max_sessions": 100,
            "session_idle_timeout": 604800,
            "query_max_results": 10000000,
            "response_max_bytes": 16 * 1024 * 1024,
            "request_timeout": 300,
            "max_concurrency": 32,
            "batch_max_calls": 100,
            "export_retention": EXPORT_RETENTION_CEILING,
            "export_max_bytes": EXPORT_MAX_BYTES_CEILING,
            "export_total_max_bytes": EXPORT_TOTAL_MAX_BYTES_CEILING,
            "export_max_files": EXPORT_MAX_FILES_CEILING,
        }
        for name, ceiling in ceilings.items():
            value = int(os.environ.get(f"AWS_MCP_{name.upper()}", getattr(defaults, name)))
            if not 1 <= value <= ceiling:
                raise ValueError(f"AWS_MCP_{name.upper()} must be between 1 and {ceiling}.")
            values[name] = value
        values["enable_file_export"] = parse_bool(
            env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True
        )
        values["client_export_dir"] = parse_client_export_dir()
        return cls(**values)


class InvalidEntry(ValueError):
    """A rejected vault entry. Messages name the item and field, never the value."""

    def __init__(self, message: str, field: str | None = None):
        super().__init__(message)
        self.field = field


@dataclass(frozen=True)
class Profile:
    name: str
    role: dict
    source_name: str
    source: dict = field(repr=False)
    auth_type: str = "assume_role"

    def metadata(self):
        return {
            "profile": self.name,
            "role_arn": self.role["role_arn"],
            "region": self.role["region"],
        }


def _text(item: str, entry: dict, name: str, pattern: str, hint: str) -> str:
    value = entry.get(name)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise InvalidEntry(f"{item}: {name} {hint}", name)
    return value


def _entries(payload: dict, section: str) -> dict:
    entries = payload.get(section)
    if not isinstance(entries, dict):
        raise InvalidEntry(f"The vault has no valid {section} section.")
    for name, entry in entries.items():
        if not NAME_PATTERN.fullmatch(name) or name == "default":
            raise InvalidEntry(
                "Names use 1 to 80 letters, digits, dots, hyphens or underscores, and cannot be 'default'.",
                "name",
            )
        if not isinstance(entry, dict) or not isinstance(entry.get("type"), str):
            raise InvalidEntry(f"{name}: type is missing.")
    return entries


def _check_fields(item: str, entry: dict, required: set, optional: set) -> None:
    allowed = required | optional | {"type", "updated_at"}
    if required - set(entry) or set(entry) - allowed:
        raise InvalidEntry(f"{item}: fields do not match its type.")


def empty_payload() -> dict:
    return {"schema_version": SCHEMA_VERSION, "sources": {}, "profiles": {}}


def parse_payload(payload: dict, redactor: Redactor) -> dict[str, Profile]:
    """Validate vault contents and return usable profiles.

    Entries with an unknown type are skipped so a newer admin service can add them.
    """
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise InvalidEntry("The vault schema version is not supported.")
    sources = {}
    unsupported = set()
    for name, entry in _entries(payload, "sources").items():
        if entry["type"] != SOURCE_TYPE:
            unsupported.add(name)
            continue
        item = f"Source {name}"
        _check_fields(item, entry, {"aws_access_key_id", "aws_secret_access_key"}, set())
        key_id = _text(
            item,
            entry,
            "aws_access_key_id",
            r"(?!ASIA)[A-Z0-9]{16,128}",
            "must be a long-term IAM access key ID.",
        )
        secret = _text(
            item,
            entry,
            "aws_secret_access_key",
            r"[A-Za-z0-9/+=_-]{16,256}",
            "is not a valid secret access key.",
        )
        # Register credentials even when no profile uses them.
        redactor.register(key_id, secret)
        sources[name] = {"aws_access_key_id": key_id, "aws_secret_access_key": secret}
    profiles = {}
    for name, entry in _entries(payload, "profiles").items():
        if entry["type"] != PROFILE_TYPE:
            continue
        item = f"Profile {name}"
        _check_fields(
            item,
            entry,
            {"source", "role_arn", "region"},
            {"duration_seconds", "role_session_name"},
        )
        source = entry["source"]
        if isinstance(source, str) and source in unsupported:
            continue
        if not isinstance(source, str) or source not in sources:
            raise InvalidEntry(f"{item}: source does not exist.", "source")
        # Sources and profiles are separate namespaces, but the SDK looks both up in one
        # dictionary. Names cannot contain a colon, so this key cannot match a profile.
        source_name = f"source:{source}"
        role = {
            "role_arn": _text(
                item,
                entry,
                "role_arn",
                r"arn:aws(?:-[a-z-]+)?:iam::\d{12}:role/[A-Za-z0-9_+=,.@/-]+",
                "must be an IAM role ARN.",
            ),
            "source_profile": source_name,
            "region": _text(
                item,
                entry,
                "region",
                r"[a-z]{2}(?:-[a-z]+)+-\d+",
                "must be an AWS region such as eu-west-1.",
            ),
        }
        if "duration_seconds" in entry:
            duration = entry["duration_seconds"]
            if type(duration) is not int or not 900 <= duration <= 43200:
                raise InvalidEntry(
                    f"{item}: duration_seconds must be between 900 and 43200.", "duration_seconds"
                )
            role["duration_seconds"] = duration
        if "role_session_name" in entry:
            role["role_session_name"] = _text(
                item,
                entry,
                "role_session_name",
                r"[A-Za-z0-9_=,.@-]{2,64}",
                "must be 2 to 64 letters, digits or _=,.@- characters.",
            )
        profiles[name] = Profile(name, role, source_name, sources[source])
    return profiles


class Profiles:
    """Profiles pulled from the admin service each time they are listed or opened."""

    def __init__(self, redactor: Redactor, client: VaultClient):
        self.redactor = redactor
        self.client = client

    def load(self) -> tuple[dict[str, Profile], list[dict]]:
        """Return current profiles and any warnings about where they came from."""
        try:
            pulled = self.client.pull()
        except InvalidResponse:
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "The admin service rejected this service's request or returned an invalid response; check the admin URL and shared secret on both services.",
            ) from None
        warnings = []
        if not pulled.available:
            warnings.append(
                {
                    "code": "VAULT_UNAVAILABLE",
                    "message": "The admin service is unavailable; showing the last accounts received, if any.",
                    "last_pulled_at": pulled.pulled_at,
                }
            )
        if pulled.payload is None:
            return {}, warnings
        try:
            profiles = parse_payload(pulled.payload, self.redactor)
        except InvalidEntry:
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "The admin service returned accounts this version cannot use.",
            ) from None
        if not profiles:
            warnings.append(
                {
                    "code": "VAULT_EMPTY",
                    "message": "No usable profiles are configured; add one in the admin service.",
                }
            )
        return profiles, warnings

    def read(self) -> dict[str, Profile]:
        return self.load()[0]

    def select(self, name: str) -> Profile:
        profiles, warnings = self.load()
        if not name or name not in profiles:
            raise ServiceError(
                "INVALID_PROFILE",
                "Select an eligible named profile from aws_list_profiles; defaults and source-only profiles are unavailable.",
                **({"warnings": warnings} if warnings else {}),
            )
        return profiles[name]
