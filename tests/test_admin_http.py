"""Sign-in, request protections, vault pages and startup rules shared by every admin screen."""

import logging
import re
import socket

import httpx
import pytest
from starlette.testclient import TestClient

import admin_server
from src.admin import auth
from src.admin.auth import PORT_SETTING, AdminSettings
from src.admin.markup import h
from src.configuration import ENV_PREFIX, SERVICE
from src.keys import SettingError
from src.security import Redactor
from src.transfer import PULL_PATH, create_request
from src.vault import Vault, decrypt
from tests.admin_fixture import (
    ORIGIN,
    PASSWORD,
    SHARED_SECRET,
    VAULT_KEY,
    csrf,
    serve,
    sign_in,
    signed_request,
)
from tests.conftest import account_payload


@pytest.fixture
def now(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock["now"])
    return clock


@pytest.fixture
def browser(admin_ui):
    return admin_ui.browser


def test_every_page_requires_sign_in(admin_ui):
    client = admin_ui.anonymous()
    routes = [route.path for route in admin_ui.app.app.routes]
    private = set(routes) - {"/health", "/login", "/static/{name}", PULL_PATH}
    assert {"/", "/vault", "/backup", "/logout", "/profiles/new"} <= private
    for path in private:
        for method in ("GET", "POST"):
            response = client.request(method, path, headers={"Origin": ORIGIN})
            assert response.status_code in (303, 405), path
            if response.status_code == 303:
                assert response.headers["location"] == "/login"
                assert not response.text


def test_session_cookie_and_sign_out(admin_ui):
    client = admin_ui.anonymous()
    response = sign_in(client)
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"__Host-{SERVICE}-admin=")
    for flag in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
        assert flag in cookie
    assert "Domain" not in cookie and "Max-Age" not in cookie
    stolen = dict(client.cookies)
    assert client.get("/").status_code == 200
    client.post("/logout", data={"csrf": csrf(client, "/")}, headers={"Origin": ORIGIN})
    assert client.get("/").status_code == 303
    replay = admin_ui.anonymous()
    replay.cookies.update(stolen)
    assert replay.get("/").status_code == 303


def test_refused_secure_cookie_is_explained(admin_ui):
    client = admin_ui.anonymous()
    assert sign_in(client).headers["location"] == "/login?signed-in"
    assert client.get("/login?signed-in").headers["location"] == "/"
    refused = admin_ui.anonymous().get("/login?signed-in")
    assert "ADMIN_INSECURE_HTTP_COOKIES" in refused.text
    assert "ADMIN_INSECURE_HTTP_COOKIES" not in admin_ui.anonymous().get("/login").text


def test_sessions_expire_when_idle_and_after_eight_hours(admin_ui, now):
    client = admin_ui.anonymous()
    sign_in(client)
    now["now"] += 1799
    assert client.get("/").status_code == 200
    now["now"] += 1800
    assert client.get("/").status_code == 303
    sign_in(client)
    for _ in range(19):
        now["now"] += 1500
        assert client.get("/").status_code == 200
    now["now"] += 1500
    assert client.get("/").status_code == 303


def test_repeated_failures_lock_every_client_out_for_five_minutes(admin_ui, now, caplog):
    caplog.set_level(logging.INFO, "admin")
    for _ in range(5):
        now["now"] += 60
        response = sign_in(admin_ui.anonymous(), password="wrong-guess-value")
        assert response.status_code == 401
    assert "wrong-guess-value" not in response.text
    locked = sign_in(admin_ui.anonymous())
    assert locked.status_code == 429 and locked.headers["retry-after"] == "300"
    now["now"] += 299
    assert sign_in(admin_ui.anonymous()).status_code == 429
    now["now"] += 1
    assert sign_in(admin_ui.anonymous()).status_code == 303
    assert "wrong-guess-value" not in caplog.text and "result=locked" in caplog.text


def test_refused_requests_cannot_fill_the_log(admin_ui, now, caplog):
    pull = TestClient(admin_ui.app)
    request = create_request(bytes(32), SERVICE)[1]
    for _ in range(50):
        assert pull.post(PULL_PATH, content=request).status_code == 401
    assert caplog.text.count("result=denied") == 1
    now["now"] += 60
    pull.post(PULL_PATH, content=request)
    assert caplog.text.count("result=denied") == 2 and "not_logged=49" in caplog.text


def test_connections_without_a_request_are_closed(admin_ui, monkeypatch):
    monkeypatch.setattr(admin_server.TimedProtocol, "header_timeout", 0.3)
    config = admin_server.server_config(admin_ui.app, 0)
    get = b"GET /health HTTP/1.1\r\nHost: x\r\n"
    with serve(admin_ui.app, config) as url:
        address = ("127.0.0.1", int(url.rsplit(":", 1)[1]))
        silent = [socket.create_connection(address, timeout=30) for _ in range(120)]
        partial = socket.create_connection(address, timeout=30)
        partial.sendall(get)
        reused = socket.create_connection(address, timeout=30)
        reused.sendall(get + b"\r\n")
        assert b"200 OK" in reused.recv(4096)
        reused.sendall(get)
        # The service still answers others while these connections are open.
        assert httpx.get(url + "/health", trust_env=False).status_code == 200
        for connection in (*silent, partial, reused):
            with connection:
                while connection.recv(4096):
                    pass


def test_wrong_username_is_indistinguishable_from_wrong_password(admin_ui):
    first = sign_in(admin_ui.anonymous(), username="admin", password="wrong-guess-value")
    second = sign_in(admin_ui.anonymous(), username="nimda", password=PASSWORD)
    assert first.status_code == second.status_code == 401
    assert first.text.replace("admin", "") == second.text.replace("nimda", "").replace("admin", "")


@pytest.mark.parametrize(
    "headers,status",
    [
        ({}, 403),
        ({"Origin": "https://attacker.test"}, 403),
        ({"Origin": "null"}, 403),
        ({"Origin": "https://admin.test:8443"}, 403),
        ({"Origin": ORIGIN, "Host": "attacker.test"}, 421),
    ],
)
def test_foreign_requests_change_nothing(admin_ui, browser, headers, status):
    before = admin_ui.vault.read()
    data = {"csrf": csrf(browser, "/"), "digest": before.digest}
    response = browser.post("/profiles/delete?name=first", data=data, headers=headers)
    assert response.status_code == status
    assert admin_ui.vault.read().digest == before.digest


def test_changes_need_this_sessions_csrf_token(admin_ui, browser):
    other = admin_ui.anonymous()
    sign_in(other)
    before = admin_ui.vault.read()
    for token in ("", "guess", csrf(other, "/")):
        response = browser.post(
            "/profiles/delete?name=first",
            data={"csrf": token, "digest": before.digest},
            headers={"Origin": ORIGIN},
        )
        assert response.status_code == 403
    assert admin_ui.vault.read().digest == before.digest


def test_oversized_body_is_refused(browser):
    response = browser.post(
        "/profiles/new", content=b"x" * (512 * 1024 + 1), headers={"Origin": ORIGIN}
    )
    assert response.status_code == 413


def test_every_response_carries_security_headers(admin_ui, browser):
    responses = [browser.get(path) for path in ("/", "/login", "/missing", "/backup", "/health")]
    responses += [
        browser.get(f"/static/{name}") for name in ("admin.css", "theme.css", "admin.js", "x.py")
    ]
    responses.append(browser.get("/", headers={"Host": "attacker.test"}))
    for response in responses:
        policy = response.headers["content-security-policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy
        assert "frame-ancestors 'none'" in policy
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "same-origin"
        assert not re.search(r"<style|\sstyle=|\son\w+=|<script>", response.text)


def test_markup_escapes_text_and_attributes():
    hostile = "\"><script>alert('x')</script>"
    assert "<script" not in h("p", hostile, title=hostile)


def test_delete_needs_confirmation_and_is_audited(admin_ui, browser, caplog):
    caplog.set_level(logging.INFO, "admin")
    page = browser.get("/profiles/delete?name=first")
    assert "Delete first?" in page.text and "first" in admin_ui.vault.read().payload["profiles"]
    response = browser.post(
        "/profiles/delete?name=first",
        data={"csrf": csrf(browser, "/"), "digest": admin_ui.vault.read().digest},
        headers={"Origin": ORIGIN},
    )
    assert response.status_code == 303
    assert set(admin_ui.vault.read().payload["profiles"]) == {"second"}
    assert "user=admin action=delete_profile item=first result=ok revision=2" in caplog.text


def test_stale_page_cannot_overwrite_a_newer_change(admin_ui, browser):
    stale = admin_ui.vault.read().digest
    newer = admin_ui.vault.update(stale, lambda current: current | {"updated_by": "other"})
    data = {"csrf": csrf(browser, "/"), "digest": stale}
    response = browser.post("/profiles/delete?name=first", data=data, headers={"Origin": ORIGIN})
    assert response.status_code == 409 and "changed while this page was open" in response.text
    assert admin_ui.vault.read().digest == newer.digest
    # The returned page carries the current version, so repeating the action succeeds.
    data["digest"] = re.search(r'name="digest" value="([^"]*)"', response.text)[1]
    response = browser.post("/profiles/delete?name=first", data=data, headers={"Origin": ORIGIN})
    assert response.status_code == 303


def test_backup_is_the_exact_encrypted_vault(admin_ui, browser):
    response = browser.get("/backup")
    assert response.content == admin_ui.vault.read().encrypted
    assert "attachment" in response.headers["content-disposition"]
    assert set(decrypt(response.content, VAULT_KEY, SERVICE)["profiles"]) == {"first", "second"}


def test_damaged_vault_is_reported_and_never_replaced(admin_ui, browser):
    path = admin_ui.directory / "vault.enc"
    path.write_text("damaged")
    assert browser.get("/").status_code == 503
    assert path.read_text() == "damaged"


def test_pulls_need_the_shared_secret_rather_than_a_session(admin_ui, browser):
    request = signed_request()[1]
    assert browser.post(PULL_PATH, content=b"{}", headers={"Origin": ORIGIN}).status_code == 400
    forged = create_request(bytes(32), SERVICE)[1]
    assert browser.post(PULL_PATH, content=forged, headers={"Origin": ORIGIN}).status_code == 401
    # MCP services may use an address that is not in the web interface's allowed hosts.
    response = admin_ui.anonymous().post(PULL_PATH, content=request, headers={"Host": "other:1"})
    assert response.status_code == 200 and "set-cookie" not in response.headers


# -- Startup --


@pytest.fixture
def environment(monkeypatch):
    values = {
        "VAULT_KEY": VAULT_KEY.hex(),
        "SHARED_SECRET": SHARED_SECRET.hex(),
        "ADMIN_PASSWORD": PASSWORD,
    }
    for name, value in values.items():
        monkeypatch.setenv(f"{ENV_PREFIX}_{name}", value)
    return lambda name, value: monkeypatch.setenv(name.replace("*", ENV_PREFIX), value)


def test_default_settings(environment):
    settings = AdminSettings.from_env(Redactor())
    assert (settings.username, settings.port) == ("admin", 8001)
    assert settings.secure_cookies and settings.cookie_name.startswith("__Host-")
    assert PASSWORD not in repr(settings) and repr(VAULT_KEY) not in repr(settings)
    assert settings.accepts_host("localhost:9000") and not settings.accepts_host("admin.test")


@pytest.mark.parametrize(
    "name,value,message",
    [
        ("*_SHARED_SECRET", VAULT_KEY.hex(), "must be different"),
        ("*_ADMIN_PASSWORD", "short-pass", "at least 12"),
        (PORT_SETTING, "80a", "whole number"),
        ("*_ADMIN_SESSION_TTL", "5", "between"),
        ("*_ADMIN_ALLOWED_HOSTS", "https://admin.test", "host or host:port"),
        ("*_ADMIN_INSECURE_HTTP_COOKIES", "yes", "'true' or 'false'"),
    ],
)
def test_unsafe_settings_stop_startup(environment, name, value, message):
    environment(name, value)
    with pytest.raises(SettingError, match=message) as error:
        AdminSettings.from_env(Redactor())
    assert VAULT_KEY.hex() not in str(error.value) and "short-pass" not in str(error.value)


def test_plain_http_cookies_need_an_explicit_setting(environment):
    environment("*_ADMIN_INSECURE_HTTP_COOKIES", "true")
    settings = AdminSettings.from_env(Redactor())
    assert not settings.secure_cookies and settings.cookie_name == f"{SERVICE}-admin"


def test_startup_refuses_a_vault_it_cannot_decrypt(environment, monkeypatch, tmp_path, capsys):
    vault = Vault(SERVICE, bytes(32), tmp_path)
    vault.update("", lambda current: account_payload())
    monkeypatch.setattr(Vault.__init__, "__defaults__", (tmp_path,))
    before = (tmp_path / "vault.enc").read_bytes()
    with pytest.raises(SystemExit) as stopped:
        admin_server.main()
    assert stopped.value.code == 1
    assert (tmp_path / "vault.enc").read_bytes() == before
