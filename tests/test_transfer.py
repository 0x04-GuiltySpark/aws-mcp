import gzip
import json
import threading

import httpx
import pytest

from src import transfer
from src.configuration import SERVICE, Profiles, ServiceError
from src.keys import SettingError
from src.security import Redactor
from src.transfer import (
    PULL_PATH,
    InvalidRequest,
    InvalidResponse,
    RequestDenied,
    VaultClient,
    create_request,
    open_response,
    parse_admin_url,
    seal_response,
    verify_request,
)
from src.vault import Vault
from tests.admin_fixture import SHARED_SECRET, VAULT_KEY, serve_vault, signed_request
from tests.conftest import account_payload

OTHER_SECRET = bytes(32)


def test_exchange_reveals_neither_secret_nor_accounts():
    nonce, request = signed_request()
    assert verify_request(request, SHARED_SECRET, SERVICE) == nonce
    response = seal_response({"note": "private"}, SHARED_SECRET, SERVICE, nonce)
    assert open_response(response, SHARED_SECRET, SERVICE, nonce) == {"note": "private"}
    traffic = request + response
    assert b"private" not in traffic and SHARED_SECRET.hex().encode() not in traffic


def test_requests_from_another_secret_or_service_are_denied():
    for secret, service in ((OTHER_SECRET, SERVICE), (SHARED_SECRET, "other-mcp")):
        with pytest.raises(RequestDenied):
            verify_request(create_request(secret, service)[1], SHARED_SECRET, SERVICE)


@pytest.mark.parametrize(
    "body", [b"", b"[]", b"{}", b"\xff", b"[" * 4000, b" " * 4097, b'{"version": 1}']
)
def test_malformed_requests_are_invalid(body):
    with pytest.raises(InvalidRequest):
        verify_request(body, SHARED_SECRET, SERVICE)


def test_response_only_answers_its_own_request():
    first, second = signed_request()[0], signed_request()[0]
    response = seal_response({}, SHARED_SECRET, SERVICE, first)
    altered = json.loads(response)
    altered["ciphertext"] = ("B" if altered["ciphertext"][0] == "A" else "A") + altered[
        "ciphertext"
    ][1:]
    for body, secret, service, nonce in (
        (response, SHARED_SECRET, SERVICE, second),
        (response, OTHER_SECRET, SERVICE, first),
        (response, SHARED_SECRET, "other-mcp", first),
        (json.dumps(altered).encode(), SHARED_SECRET, SERVICE, first),
        (b"<html>", SHARED_SECRET, SERVICE, first),
    ):
        with pytest.raises(InvalidResponse):
            open_response(body, secret, service, nonce)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "admin:8000",
        "ftp://admin",
        "http://",
        "http://user:private@admin",
        "http://admin/?private",
        "http://admin/#private",
        "http://admin:99999",
    ],
)
def test_unsafe_admin_urls_are_rejected(value):
    with pytest.raises(SettingError, match="TEST_URL") as error:
        parse_admin_url(value, name="TEST_URL")
    assert "private" not in str(error.value)


def test_admin_url_may_include_a_proxy_path():
    assert parse_admin_url("https://admin.test/vault/", name="X") == (
        "https://admin.test/vault" + PULL_PATH
    )


def test_outage_keeps_last_accounts_and_then_recovers(accounts, monkeypatch):
    now = 1000.0
    monkeypatch.setattr(transfer.time, "monotonic", lambda: now)
    profiles = Profiles(Redactor(), accounts.client())
    accounts.status = 503
    assert profiles.load()[0] == {}
    assert profiles.load()[1][0] == {
        "code": "VAULT_UNAVAILABLE",
        "message": profiles.load()[1][0]["message"],
        "last_pulled_at": None,
    }
    assert accounts.requests == 1  # Repeated calls wait before contacting a failed service.
    now += 6
    accounts.status = 200
    available, warnings = profiles.load()
    assert set(available) == {"first", "second"} and warnings == []
    now += 1
    accounts.status = 502
    available, warnings = profiles.load()
    assert set(available) == {"first", "second"}
    assert warnings[0]["code"] == "VAULT_UNAVAILABLE" and warnings[0]["last_pulled_at"]


@pytest.mark.parametrize("status", [302, 401, 404])
def test_rejection_discards_accounts_until_the_service_accepts_again(accounts, status):
    profiles = Profiles(Redactor(), accounts.client())
    assert profiles.read()
    accounts.status = status
    for _ in range(2):
        with pytest.raises(ServiceError) as error:
            profiles.load()
        assert error.value.code == "CONFIGURATION_ERROR"
    accounts.status = 503
    assert profiles.load()[0] == {}
    accounts.status = 200
    profiles.client._failed = float("-inf")
    assert set(profiles.read()) == {"first", "second"}


def test_compressed_reply_is_refused_before_it_expands():
    encodings = []

    def answer(request):
        encodings.append(request.headers["accept-encoding"])
        return httpx.Response(
            200,
            headers={"Content-Encoding": "gzip"},
            stream=httpx.ByteStream(gzip.compress(bytes(1024))),
        )

    client = VaultClient(
        "http://admin.test", SHARED_SECRET, SERVICE, transport=httpx.MockTransport(answer)
    )
    decoded = []
    original = httpx.Response.iter_bytes
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            httpx.Response,
            "iter_bytes",
            lambda self, *args: decoded.append(self) or original(self, *args),
        )
        with pytest.raises(InvalidResponse):
            client.pull()
    assert encodings == ["identity"] and not decoded


def test_waiting_callers_share_one_pull(accounts):
    client = accounts.client()
    started, release = threading.Event(), threading.Event()
    waiting = threading.Semaphore(0)
    lock = threading.Lock()
    fetch = client._fetch
    calls = []

    class CountedLock:
        def __enter__(self):
            waiting.release()
            lock.acquire()

        def __exit__(self, *error):
            lock.release()

    def slow():
        calls.append(None)
        if len(calls) == 1:
            started.set()
            assert release.wait(30)
        return fetch()

    client._lock, client._fetch = CountedLock(), slow
    threads = [threading.Thread(target=client.pull) for _ in range(5)]
    threads[0].start()
    assert started.wait(30)
    for thread in threads[1:]:
        thread.start()
    for _ in threads:
        assert waiting.acquire(timeout=30)
    release.set()
    for thread in threads:
        thread.join(30)
    # The first pull may predate a change the waiting callers need, so they share a second one.
    assert len(calls) == 2


async def test_pull_endpoint_over_http(tmp_path):
    vault = Vault(SERVICE, VAULT_KEY, tmp_path)
    with serve_vault(vault) as url, httpx.Client(trust_env=False) as http:
        client = VaultClient(url + PULL_PATH, SHARED_SECRET, SERVICE)
        assert client.pull().payload["profiles"] == {}
        vault.update("", lambda current: account_payload())
        assert set(client.pull().payload["profiles"]) == {"first", "second"}
        denied = http.post(url + PULL_PATH, content=create_request(OTHER_SECRET, SERVICE)[1])
        assert denied.status_code == 401 and denied.json() == {"error": "denied"}
        assert http.post(url + PULL_PATH, content=b"x" * 5000).status_code == 413
        assert http.post(url + PULL_PATH, content=b"{}").status_code == 400
        assert http.get(url + PULL_PATH).status_code == 405
        (tmp_path / "vault.enc").write_text("damaged")
        assert http.post(url + PULL_PATH, content=signed_request()[1]).status_code == 503
        client.close()
