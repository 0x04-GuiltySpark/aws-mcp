"""Admin settings, sign-in limits and server-side sessions."""

import hashlib
import hmac
import logging
import math
import os
import re
import secrets
import socket
import time
from dataclasses import dataclass, field

from src.configuration import ENV_PREFIX, SERVICE, parse_bool
from src.keys import SettingError, read_key, read_secret
from src.vault import DATA_DIRECTORY

DEFAULT_PORT = 8001
PORT_SETTING = f"{ENV_PREFIX.removesuffix('_MCP')}_ADMIN_UI_PORT"
PASSWORD_MIN_LENGTH = 12
SESSION_MAX_AGE = 8 * 3600
MAX_SESSIONS = 100
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
logger = logging.getLogger("admin")


def _integer(name: str, default: int, low: int, high: int) -> int:
    value = os.environ.get(name, "").strip() or str(default)
    if not re.fullmatch(r"[0-9]{1,6}", value) or not low <= int(value) <= high:
        raise SettingError(f"{name} must be a whole number between {low} and {high}.")
    return int(value)


def _hosts(raw: str) -> frozenset[str]:
    hosts = {item.strip().lower() for item in raw.split(",") if item.strip()}
    for host in hosts:
        if not re.fullmatch(r"[a-z0-9._-]+(?::[0-9]{1,5})?", host):
            raise SettingError(
                f"{ENV_PREFIX}_ADMIN_ALLOWED_HOSTS must list host or host:port values."
            )
    return frozenset(hosts)


@dataclass(frozen=True)
class AdminSettings:
    username: str
    password: str = field(repr=False)
    vault_key: bytes = field(repr=False)
    shared_secret: bytes = field(repr=False)
    port: int = DEFAULT_PORT
    session_ttl: int = 1800
    secure_cookies: bool = True
    allowed_hosts: frozenset[str] = frozenset()

    @classmethod
    def from_env(cls, redactor):
        vault_key = read_key(f"{ENV_PREFIX}_VAULT_KEY", redactor, outside=DATA_DIRECTORY)
        shared_secret = read_key(f"{ENV_PREFIX}_SHARED_SECRET", redactor, outside=DATA_DIRECTORY)
        if hmac.compare_digest(vault_key, shared_secret):
            raise SettingError(
                f"{ENV_PREFIX}_VAULT_KEY and {ENV_PREFIX}_SHARED_SECRET must be different."
            )
        username = os.environ.get(f"{ENV_PREFIX}_ADMIN_USERNAME", "").strip() or "admin"
        if not re.fullmatch(r"[A-Za-z0-9_.@+-]{1,80}", username):
            raise SettingError(
                f"{ENV_PREFIX}_ADMIN_USERNAME must be 1 to 80 letters, digits or _.@+- characters."
            )
        password = read_secret(f"{ENV_PREFIX}_ADMIN_PASSWORD", outside=DATA_DIRECTORY)
        if len(password) < PASSWORD_MIN_LENGTH:
            raise SettingError(
                f"{ENV_PREFIX}_ADMIN_PASSWORD must have at least {PASSWORD_MIN_LENGTH} characters."
            )
        name = f"{ENV_PREFIX}_ADMIN_INSECURE_HTTP_COOKIES"
        try:
            insecure = parse_bool(env_var=name, default=False)
        except ValueError:
            raise SettingError(f"{name} must be 'true' or 'false'.") from None
        return cls(
            username=username,
            password=password,
            vault_key=vault_key,
            shared_secret=shared_secret,
            port=_integer(PORT_SETTING, DEFAULT_PORT, 1, 65535),
            session_ttl=_integer(f"{ENV_PREFIX}_ADMIN_SESSION_TTL", 1800, 60, SESSION_MAX_AGE),
            secure_cookies=not insecure,
            allowed_hosts=_hosts(os.environ.get(f"{ENV_PREFIX}_ADMIN_ALLOWED_HOSTS", ""))
            | {socket.gethostname().lower(), "localhost", "127.0.0.1"},
        )

    @property
    def cookie_name(self) -> str:
        # Browsers accept the __Host- prefix only on Secure cookies for this exact host.
        return f"{'__Host-' if self.secure_cookies else ''}{SERVICE}-admin"

    def accepts_host(self, host: str) -> bool:
        host = host.lower()
        return host in self.allowed_hosts or host.rsplit(":", 1)[0] in self.allowed_hosts

    def accepts_login(self, username: str, password: str) -> bool:
        def same(given: str, expected: str) -> bool:
            digests = [
                hashlib.sha256(value.encode("utf-8", "replace")).digest()
                for value in (given, expected)
            ]
            return hmac.compare_digest(*digests)

        # Evaluate both so timing does not show which one was wrong.
        return bool(same(username, self.username) & same(password, self.password))


class LoginLimiter:
    """A global limit, because clients behind a proxy share one address."""

    def __init__(self):
        self._failures = []
        self._locked_until = 0.0

    def wait_seconds(self) -> int:
        return max(0, math.ceil(self._locked_until - time.monotonic()))

    def failed(self) -> None:
        now = time.monotonic()
        self._failures = [at for at in self._failures if now - at < LOCKOUT_SECONDS] + [now]
        if len(self._failures) >= MAX_FAILURES:
            self._locked_until = now + LOCKOUT_SECONDS
            self._failures.clear()

    def succeeded(self) -> None:
        self._failures.clear()


class RepeatedWarning:
    """Log a warning at most once a minute, so refused requests cannot fill the log."""

    def __init__(self):
        self._next = float("-inf")
        self._skipped = 0

    def log(self, message: str, *args) -> None:
        now = time.monotonic()
        if now < self._next:
            self._skipped += 1
            return
        logger.warning(f"{message} not_logged=%d", *args, self._skipped)
        self._next = now + 60
        self._skipped = 0


@dataclass
class AdminSession:
    username: str
    csrf: str = field(repr=False)
    created: float
    last_used: float
    notices: list = field(default_factory=list, repr=False)


class AdminSessions:
    def __init__(self, idle_timeout: int):
        self.idle_timeout = idle_timeout
        self._sessions = {}

    @staticmethod
    def _key(token: str) -> bytes:
        return hashlib.sha256(token.encode("utf-8", "replace")).digest()

    def _expire(self) -> None:
        now = time.monotonic()
        for key, session in list(self._sessions.items()):
            if (
                now - session.last_used >= self.idle_timeout
                or now - session.created >= SESSION_MAX_AGE
            ):
                del self._sessions[key]

    def create(self, username: str) -> str:
        self._expire()
        if len(self._sessions) >= MAX_SESSIONS:
            oldest = min(self._sessions, key=lambda key: self._sessions[key].last_used)
            del self._sessions[oldest]
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        self._sessions[self._key(token)] = AdminSession(
            username, secrets.token_urlsafe(32), now, now
        )
        return token

    def get(self, token: str) -> AdminSession | None:
        self._expire()
        session = self._sessions.get(self._key(token))
        if session is not None:
            session.last_used = time.monotonic()
        return session

    def end(self, token: str) -> None:
        self._sessions.pop(self._key(token), None)
