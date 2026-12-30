"""Independent logical sessions backed by botocore's in-memory AssumeRole provider."""

import time
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from threading import RLock

import boto3
import botocore.session
from botocore.config import Config
from botocore.credentials import AssumeRoleProvider, CredentialResolver

from src.configuration import Profile, Profiles, ServiceError, Settings
from src.security import Redactor


def client_config(settings: Settings):
    return Config(
        connect_timeout=min(10, settings.request_timeout),
        read_timeout=settings.request_timeout,
        retries={"total_max_attempts": 1},
        ignore_configured_endpoint_urls=True,
        max_pool_connections=settings.max_concurrency,
    )


def assumed_session(profile: Profile, settings: Settings):
    snapshot = {"profiles": {profile.name: profile.role, profile.source_name: profile.source}}
    core = botocore.session.Session()
    core.set_config_variable("config_file", "/dev/null")
    core.set_config_variable("credentials_file", "/dev/null")
    core.set_config_variable("profile", profile.name)
    core.set_config_variable("region", profile.role["region"])
    # Botocore exposes no setter for full_config. A validated snapshot also prevents
    # later file changes from switching an existing session's source or role.
    core._config = snapshot

    def sts_client(service, **kwargs):
        return core.create_client(
            service, region_name=profile.role["region"], config=client_config(settings), **kwargs
        )

    provider = AssumeRoleProvider(
        load_config=lambda: snapshot,
        client_creator=sts_client,
        cache={},
        profile_name=profile.name,
    )
    # No environment, process, web identity, container or instance-metadata provider.
    core.register_component("credential_provider", CredentialResolver([provider]))
    return boto3.Session(botocore_session=core)


def credential_session(profile: Profile, settings: Settings):
    if profile.auth_type == "assume_role":
        return assumed_session(profile, settings)
    raise ServiceError("INVALID_PROFILE", "This profile's sign-in type is not supported.")


@dataclass
class AccountSession:
    session_id: str
    profile: Profile
    sdk: boto3.Session = field(repr=False)
    account: str
    arn: str
    created_at: float
    last_used: float
    clients: dict = field(default_factory=dict, repr=False)
    lock: RLock = field(default_factory=RLock, repr=False)
    users: int = 0

    def metadata(self):
        return {
            "session_id": self.session_id,
            "profile": self.profile.name,
            "account": self.account,
            "arn": self.arn,
            "region": self.profile.role["region"],
            "created_at": self.created_at,
            "last_used": self.last_used,
            "status": "active",
        }

    def dispose(self):
        for client in self.clients.values():
            client.close()
        self.clients.clear()


class Sessions:
    def __init__(self, settings: Settings, profiles: Profiles, redactor: Redactor):
        self.settings = settings
        self.profiles = profiles
        self.redactor = redactor
        self._sessions = {}
        self._lock = RLock()
        self._opening = 0

    def _expire(self):
        now = time.time()
        for key, session in list(self._sessions.items()):
            if not session.users and now - session.last_used >= self.settings.session_idle_timeout:
                session.dispose()
                del self._sessions[key]

    def open(self, profile_name: str):
        profile = self.profiles.select(profile_name)
        with self._lock:
            self._expire()
            if len(self._sessions) + self._opening >= self.settings.max_sessions:
                raise ServiceError(
                    "SESSION_LIMIT", "Close an active session before opening another."
                )
            self._opening += 1
        try:
            sdk = credential_session(profile, self.settings)
            self.redactor.credentials(sdk.get_credentials())
            with closing(
                sdk.client(
                    "sts", region_name=profile.role["region"], config=client_config(self.settings)
                )
            ) as client:
                identity = client.get_caller_identity()
            self.redactor.credentials(sdk.get_credentials())
            role_arn = profile.role["role_arn"]
            expected_account = role_arn.split(":")[4]
            expected_role = role_arn.rsplit("/", 1)[-1]
            arn = identity["Arn"]
            if identity["Account"] != expected_account or not arn.startswith(
                f"arn:{role_arn.split(':')[1]}:sts::{expected_account}:assumed-role/{expected_role}/"
            ):
                raise ServiceError(
                    "IDENTITY_MISMATCH", "STS identity does not match the explicitly selected role."
                )
            now = time.time()
            session = AccountSession(
                uuid.uuid4().hex, profile, sdk, identity["Account"], arn, now, now
            )
            with self._lock:
                self._sessions[session.session_id] = session
            return session.metadata()
        finally:
            with self._lock:
                self._opening -= 1

    def _find(self, session_id: str):
        if not session_id:
            raise ServiceError(
                "SESSION_REQUIRED", "Provide an explicit session_id from aws_open_session."
            )
        session = self._sessions.get(session_id)
        if session is None:
            raise ServiceError(
                "SESSION_NOT_FOUND",
                "Session is unknown, closed or lost after restart. Explicitly reopen the previously selected profile and verify its identity; do not replay operations with uncertain execution status.",
                reopen_required=True,
            )
        if (
            not session.users
            and time.time() - session.last_used >= self.settings.session_idle_timeout
        ):
            session.dispose()
            del self._sessions[session_id]
            raise ServiceError(
                "SESSION_EXPIRED",
                "Session idle timeout elapsed. Explicitly reopen the selected profile and verify its identity.",
                reopen_required=True,
            )
        return session

    @contextmanager
    def use(self, session_id: str):
        with self._lock:
            session = self._find(session_id)
            session.users += 1
        try:
            # Boto3 Session construction and client caching are serialised per identity.
            with session.lock:
                self.redactor.credentials(session.sdk.get_credentials())
                yield session
        finally:
            with self._lock:
                session.last_used = time.time()
                session.users -= 1

    def client(self, session: AccountSession, service: str, region: str, verify: bool = True):
        key = (service, region, verify)
        if key not in session.clients:
            session.clients[key] = session.sdk.client(
                service,
                region_name=region,
                config=client_config(self.settings),
                verify=None if verify else False,
            )
        return session.clients[key]

    def list(self):
        with self._lock:
            self._expire()
            return [session.metadata() for session in self._sessions.values()]

    def info(self, session_id: str):
        with self._lock:
            return self._find(session_id).metadata()

    def close(self, session_id: str):
        with self._lock:
            session = self._find(session_id)
            if session.users:
                raise ServiceError(
                    "SESSION_BUSY", "Wait for the active query before closing this session."
                )
            session.dispose()
            del self._sessions[session_id]
        return {"session_id": session_id, "status": "closed"}


def source_identity(source: dict, region: str, settings: Settings) -> str:
    """Return the ARN that owns a source access key. This call needs no IAM permissions."""
    core = botocore.session.Session()
    core.set_config_variable("config_file", "/dev/null")
    core.set_config_variable("credentials_file", "/dev/null")
    core.set_credentials(source["aws_access_key_id"], source["aws_secret_access_key"])
    with closing(
        core.create_client("sts", region_name=region, config=client_config(settings))
    ) as client:
        return client.get_caller_identity()["Arn"]
