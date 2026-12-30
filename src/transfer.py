"""Authenticated, encrypted transfer of accounts from the admin service to the MCP service.

The shared secret is never sent. Requests are signed, and each response is encrypted with a
key derived from the shared secret and that request's nonce.
"""

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Lock
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.keys import SettingError, decode64, encode64

PULL_PATH = "/v1/vault"
VERSION = 1
REQUEST_NONCE_BYTES = 32
RESPONSE_NONCE_BYTES = 12
REQUEST_MAX_BYTES = 4096
RESPONSE_MAX_BYTES = 8 * 1024**2
PULL_TIMEOUT = 5.0
RETRY_DELAY = 5.0


class InvalidRequest(Exception):
    """The request is not a valid pull message."""


class RequestDenied(Exception):
    """The request was not signed with this service's shared secret."""


class InvalidResponse(Exception):
    """The response is not an authentic answer to this request."""


def _derive(secret: bytes, service: str, purpose: str, salt: bytes | None = None) -> bytes:
    info = f"{service}:pull:v{VERSION}:{purpose}".encode()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def _signature(secret: bytes, service: str, nonce: bytes) -> bytes:
    # The nonce has a fixed length, so this encoding is unambiguous.
    message = f"{service}:pull:v{VERSION}:".encode() + nonce
    return hmac.new(_derive(secret, service, "request"), message, hashlib.sha256).digest()


def _response_data(service: str, request_nonce: bytes) -> bytes:
    return f"{service}:pull:v{VERSION}:response:".encode() + request_nonce


def create_request(secret: bytes, service: str) -> tuple[bytes, bytes]:
    """Return the request nonce and the encoded request body."""
    nonce = os.urandom(REQUEST_NONCE_BYTES)
    body = {
        "version": VERSION,
        "service": service,
        "nonce": encode64(nonce),
        "mac": encode64(_signature(secret, service, nonce)),
    }
    return nonce, json.dumps(body).encode()


def verify_request(body: bytes, secret: bytes, service: str) -> bytes:
    """Return the nonce of a correctly signed request."""
    try:
        if len(body) > REQUEST_MAX_BYTES:
            raise ValueError
        message = json.loads(body)
        if set(message) != {"version", "service", "nonce", "mac"}:
            raise ValueError
        if type(message["version"]) is not int or message["version"] != VERSION:
            raise ValueError
        nonce, mac = decode64(message["nonce"]), decode64(message["mac"])
        if len(nonce) != REQUEST_NONCE_BYTES:
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise InvalidRequest from None
    if message["service"] != service or not hmac.compare_digest(
        mac, _signature(secret, service, nonce)
    ):
        raise RequestDenied
    return nonce


def seal_response(payload: dict, secret: bytes, service: str, request_nonce: bytes) -> bytes:
    nonce = os.urandom(RESPONSE_NONCE_BYTES)
    key = _derive(secret, service, "response", request_nonce)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _response_data(service, request_nonce))
    return json.dumps(
        {"version": VERSION, "nonce": encode64(nonce), "ciphertext": encode64(ciphertext)}
    ).encode()


def open_response(body: bytes, secret: bytes, service: str, request_nonce: bytes) -> dict:
    try:
        message = json.loads(body)
        if set(message) != {"version", "nonce", "ciphertext"}:
            raise ValueError
        if type(message["version"]) is not int or message["version"] != VERSION:
            raise ValueError
        nonce = decode64(message["nonce"])
        if len(nonce) != RESPONSE_NONCE_BYTES:
            raise ValueError
        plaintext = AESGCM(_derive(secret, service, "response", request_nonce)).decrypt(
            nonce, decode64(message["ciphertext"]), _response_data(service, request_nonce)
        )
        payload = json.loads(plaintext)
        if not isinstance(payload, dict):
            raise ValueError
        return payload
    except (InvalidTag, ValueError, TypeError, RecursionError):
        raise InvalidResponse from None


def parse_admin_url(value: str, *, name: str) -> str:
    """Return the pull endpoint for a configured admin service base URL."""
    try:
        url = urlsplit(value.strip())
        valid = (
            url.scheme in ("http", "https")
            and url.hostname
            and url.port != 0
            and url.username is None
            and url.password is None
            and not url.query
            and not url.fragment
        )
    except ValueError:
        valid = False
    if not valid:
        raise SettingError(
            f"{name} must be an http:// or https:// URL without credentials, a query or a fragment."
        )
    return f"{url.scheme}://{url.netloc}{url.path.rstrip('/')}{PULL_PATH}"


@dataclass(frozen=True)
class Pulled:
    # None until the first successful pull.
    payload: dict | None = field(repr=False)
    pulled_at: str | None
    available: bool


class VaultClient:
    """Pull accounts on demand and keep the last successful result in memory."""

    def __init__(
        self,
        url: str,
        secret: bytes,
        service: str,
        transport: httpx.BaseTransport | None = None,
    ):
        self.url = url
        self.service = service
        self._secret = secret
        self._lock = Lock()
        self._result = Pulled(None, None, False)
        self._started = float("-inf")
        self._failed = float("-inf")
        self._http = httpx.Client(
            timeout=PULL_TIMEOUT, follow_redirects=False, trust_env=False, transport=transport
        )

    def close(self) -> None:
        self._http.close()

    def pull(self) -> Pulled:
        """Return current accounts, or the last known ones if the service is unavailable.

        InvalidResponse means the admin service rejected the shared secret or answered with
        something that cannot be authenticated; previously pulled accounts are discarded.
        """
        requested = time.monotonic()
        with self._lock:
            now = time.monotonic()
            # Another caller's pull that began after this request is recent enough to share.
            if self._started >= requested or now - self._failed < RETRY_DELAY:
                return self._result
            self._started = now
            try:
                payload = self._fetch()
            except InvalidResponse:
                self._result = Pulled(None, None, False)
                # A shared pull must not report rejected credentials as an outage.
                self._started = float("-inf")
                raise
            if payload is None:
                self._failed = time.monotonic()
                self._result = Pulled(self._result.payload, self._result.pulled_at, False)
            else:
                self._failed = float("-inf")
                pulled_at = datetime.now(UTC).isoformat(timespec="seconds")
                self._result = Pulled(payload, pulled_at, True)
            return self._result

    def _fetch(self) -> dict | None:
        """Return the payload, or None when the admin service is unavailable."""
        nonce, content = create_request(self._secret, self.service)
        deadline = time.monotonic() + PULL_TIMEOUT
        body = bytearray()
        try:
            with self._http.stream(
                "POST",
                self.url,
                content=content,
                headers={"Content-Type": "application/json", "Accept-Encoding": "identity"},
            ) as response:
                if response.status_code >= 500 or response.status_code in (408, 429):
                    return None
                # A small compressed reply could expand past the size limit in one chunk.
                if response.status_code != 200 or "content-encoding" in response.headers:
                    raise InvalidResponse
                for chunk in response.iter_bytes():
                    body.extend(chunk)
                    if len(body) > RESPONSE_MAX_BYTES:
                        raise InvalidResponse
                    if time.monotonic() > deadline:
                        return None
        except httpx.HTTPError:
            return None
        return open_response(bytes(body), self._secret, self.service, nonce)
