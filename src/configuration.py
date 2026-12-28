"""Dedicated AWS files are the only source of identities and source credentials."""

import configparser
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from src.security import CREDENTIAL_FIELDS, Redactor

AWS_DIRECTORY = Path("/config/.aws")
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


def parse_export_dir(
    raw: str | None = None,
    *,
    env_var: str = "AWS_MCP_CLIENT_EXPORT_DIR",
    default: Path = EXPORT_DIR,
) -> Path:
    value = os.environ.get(env_var, "") if raw is None else raw
    value = value.strip()
    if not value:
        return default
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
        export_dir = parse_export_dir(env_var="AWS_MCP_CONTAINER_EXPORT_DIR", default=EXPORT_DIR)
        values["export_dir"] = export_dir
        values["client_export_dir"] = parse_export_dir(
            env_var="AWS_MCP_CLIENT_EXPORT_DIR", default=export_dir
        )
        return cls(**values)


@dataclass(frozen=True)
class Profile:
    name: str
    role: dict
    source_name: str
    source: dict = field(repr=False)

    def metadata(self):
        return {
            "profile": self.name,
            "role_arn": self.role["role_arn"],
            "region": self.role["region"],
        }


class Profiles:
    def __init__(self, redactor: Redactor, directory: Path = AWS_DIRECTORY):
        self.directory = directory
        self.redactor = redactor

    def read(self) -> dict[str, Profile]:
        files = []
        try:
            for name in ("config", "credentials"):
                parser = configparser.RawConfigParser()
                with (self.directory / name).open(encoding="utf-8") as stream:
                    parser.read_file(stream)
                # Register even unused credentials; never return parser errors containing file lines.
                for section in parser.values():
                    for key, value in section.items():
                        if key.replace("_", "").lower() in CREDENTIAL_FIELDS:
                            self.redactor.register(value)
                files.append(parser)
        except (OSError, UnicodeError, configparser.Error):
            raise ServiceError(
                "CONFIGURATION_ERROR",
                "Cannot read valid dedicated AWS config and credentials files.",
            ) from None
        config, credentials = files
        if config.defaults() or credentials.defaults():
            raise ServiceError("CONFIGURATION_ERROR", "INI DEFAULT inheritance is unsupported.")
        profiles = {}
        supported_role = {
            "role_arn",
            "source_profile",
            "region",
            "duration_seconds",
            "role_session_name",
        }
        supported_source = {"aws_access_key_id", "aws_secret_access_key"}
        for section in config.sections():
            if not section.startswith("profile ") or section == "profile default":
                continue
            name = section.removeprefix("profile ")
            role = dict(config[section])
            source_name = role.get("source_profile", "")
            if not source_name or source_name == "default" or source_name not in credentials:
                continue
            source = dict(credentials[source_name])
            source_config = (
                dict(config[f"profile {source_name}"]) if f"profile {source_name}" in config else {}
            )
            if (
                not name
                or set(role) - supported_role
                or set(source) != supported_source
                or set(source_config) - {"region"}
                or not all(source.values())
                or source["aws_access_key_id"].startswith("ASIA")
                or not re.fullmatch(
                    r"arn:aws(?:-[a-z-]+)?:iam::\d{12}:role/.+", role.get("role_arn", "")
                )
                or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d+", role.get("region", ""))
            ):
                continue
            if "duration_seconds" in role and not role["duration_seconds"].isdigit():
                continue
            profiles[name] = Profile(name, role, source_name, source)
        return profiles

    def select(self, name: str) -> Profile:
        profiles = self.read()
        if not name or name not in profiles:
            raise ServiceError(
                "INVALID_PROFILE",
                "Select an eligible named profile from aws_list_profiles; defaults and source-only profiles are unavailable.",
            )
        return profiles[name]
