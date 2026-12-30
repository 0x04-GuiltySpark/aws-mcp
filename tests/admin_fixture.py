"""Pull endpoints and a signed-in admin interface over temporary encrypted vaults."""

import copy
import re
import socket
import threading
import time
from contextlib import contextmanager

import httpx
import uvicorn
from starlette.testclient import TestClient

from src.admin.auth import AdminSettings
from src.admin.ui import create_app
from src.configuration import SERVICE
from src.security import Redactor
from src.transfer import PULL_PATH, VaultClient, create_request, seal_response, verify_request
from src.vault import Vault

VAULT_KEY = bytes(range(32))
SHARED_SECRET = bytes(range(32, 64))
PASSWORD = "synthetic-admin-password"
ORIGIN = "https://admin.test"


class Accounts:
    """In-memory admin service whose contents and availability a test can change."""

    def __init__(self, payload: dict | None):
        self.payload = copy.deepcopy(payload)
        self.status = 200
        self.requests = 0

    def answer(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        nonce = verify_request(request.content, SHARED_SECRET, SERVICE)
        if self.status != 200:
            return httpx.Response(self.status, json={"error": "test"})
        return httpx.Response(
            200, content=seal_response(self.payload, SHARED_SECRET, SERVICE, nonce)
        )

    def client(self) -> VaultClient:
        return VaultClient(
            "http://admin.test" + PULL_PATH,
            SHARED_SECRET,
            SERVICE,
            transport=httpx.MockTransport(self.answer),
        )


@contextmanager
def serve(app, config: uvicorn.Config | None = None):
    """Run an ASGI app on a loopback port and yield its base URL."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        server = uvicorn.Server(config or uvicorn.Config(app, log_config=None, access_log=False))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 90
        while not server.started:
            assert thread.is_alive() and time.monotonic() < deadline
            time.sleep(0.02)
        try:
            yield f"http://127.0.0.1:{port}"
        finally:
            server.should_exit = True
            thread.join(timeout=30)


@contextmanager
def serve_vault(vault: Vault):
    with serve(create_app(admin_settings(), vault, Redactor())) as url:
        yield url


def signed_request() -> tuple[bytes, bytes]:
    return create_request(SHARED_SECRET, SERVICE)


def admin_settings() -> AdminSettings:
    return AdminSettings(
        "admin", PASSWORD, VAULT_KEY, SHARED_SECRET, allowed_hosts=frozenset({"admin.test"})
    )


def sign_in(client: TestClient, username: str = "admin", password: str = PASSWORD):
    return client.post(
        "/login", data={"username": username, "password": password}, headers={"Origin": ORIGIN}
    )


def csrf(client: TestClient, path: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', client.get(path).text)[1]


class AdminInterface:
    """The admin application over one vault, with a signed-in browser."""

    def __init__(self, directory, payload: dict | None):
        self.directory = directory
        self.vault = Vault(SERVICE, VAULT_KEY, directory)
        if payload is not None:
            self.vault.update("", lambda current: payload)
        self.redactor = Redactor()
        self.app = create_app(admin_settings(), self.vault, self.redactor)
        self.browser = self.anonymous()
        assert sign_in(self.browser).status_code == 303

    def anonymous(self) -> TestClient:
        return TestClient(self.app, base_url=ORIGIN, follow_redirects=False)

    def pull_client(self) -> VaultClient:
        pull = TestClient(self.app, base_url=ORIGIN)

        def answer(request):
            response = pull.post(PULL_PATH, content=request.content)
            return httpx.Response(response.status_code, content=response.content)

        return VaultClient(
            ORIGIN + PULL_PATH, SHARED_SECRET, SERVICE, transport=httpx.MockTransport(answer)
        )

    def submit(self, path: str, files=None, digest: str | None = None, **fields):
        data = {
            "csrf": csrf(self.browser, "/"),
            "digest": self.vault.read().digest if digest is None else digest,
            "mode": "test",
        } | fields
        return self.browser.post(path, data=data, files=files, headers={"Origin": ORIGIN})
