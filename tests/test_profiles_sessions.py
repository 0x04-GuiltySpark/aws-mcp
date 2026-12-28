import concurrent.futures
from datetime import UTC, datetime, timedelta
from pathlib import Path

import botocore.session
import pytest
from botocore.stub import ANY, Stubber

from server import parse_allowed_hosts, parse_port
from src import sessions
from src.configuration import (
    EXPORT_DIR,
    Profiles,
    ServiceError,
    Settings,
    parse_bool,
    parse_export_dir,
)
from src.security import REDACTED, Redactor
from src.sessions import Sessions, assumed_session
from tests.conftest import SOURCE_KEY, SOURCE_SECRET


@pytest.mark.parametrize(
    "raw,expected", [("8000", 8000), (" 7014 ", 7014), ("1", 1), ("65535", 65535)]
)
def test_parse_port_accepts_valid_ports(raw, expected):
    assert parse_port(raw) == expected


@pytest.mark.parametrize("raw", ["", "0", "65536", "-1", "abc", "8000.0"])
def test_parse_port_rejects_invalid_ports(raw):
    with pytest.raises(ValueError, match="PORT"):
        parse_port(raw)


def test_parse_allowed_hosts_and_client_export_dir():
    hosts, origins = parse_allowed_hosts(8000, "aws, custom-host:9000, ")
    assert "aws:8000" in hosts and "custom-host:9000" in hosts
    assert "http://aws:8000" in origins and "http://custom-host:9000" in origins
    assert parse_export_dir("") == EXPORT_DIR
    assert parse_export_dir("/exports/aws-mcp") == Path("/exports/aws-mcp")
    for invalid in ("relative/path", "/exports/../secret"):
        with pytest.raises(ValueError, match="AWS_MCP_CLIENT_EXPORT_DIR"):
            parse_export_dir(invalid)


def test_parse_bool_and_file_export_env(monkeypatch):
    assert parse_bool("", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True) is True
    assert parse_bool("true", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=False) is True
    assert parse_bool(" FALSE ", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True) is False
    for invalid in ("1", "0", "yes", "off"):
        with pytest.raises(ValueError, match="AWS_MCP_ENABLE_FILE_EXPORT"):
            parse_bool(invalid, env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True)
    monkeypatch.setenv("AWS_MCP_ENABLE_FILE_EXPORT", "false")
    assert Settings.from_env().enable_file_export is False


def test_profile_discovery_and_source_rejection(profile_files):
    profiles = Profiles(Redactor(), profile_files)
    assert set(profiles.read()) == {"first", "second"}
    for name in ("", "default", "source", "unknown"):
        with pytest.raises(ServiceError, match="eligible named profile"):
            profiles.select(name)


@pytest.mark.parametrize(
    "setting",
    [
        "mfa_serial=x",
        "external_id=x",
        "credential_source=Environment",
        "credential_process=echo nope",
        "web_identity_token_file=/tmp/nope",
        "source_profile=first",
    ],
)
def test_unsupported_providers_are_ineligible(profile_files, setting):
    path = profile_files / "config"
    text = path.read_text()
    if setting.startswith("source_profile="):
        text = text.replace("source_profile=source", setting, 1)
    else:
        text = text.replace("[profile second]", setting + "\n[profile second]")
    path.write_text(text)
    assert "first" not in Profiles(Redactor(), profile_files).read()


def test_files_required_no_ambient_fallback(profile_files, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
    (profile_files / "credentials").unlink()
    with pytest.raises(ServiceError) as error:
        Profiles(Redactor(), profile_files).select("first")
    assert error.value.code == "CONFIGURATION_ERROR"


def test_config_reload_and_source_value_redaction(profile_files):
    redactor = Redactor()
    profiles = Profiles(redactor, profile_files)
    profiles.read()
    assert redactor.text(SOURCE_KEY + " " + SOURCE_SECRET) == REDACTED + " " + REDACTED
    (profile_files / "config").write_text("")
    assert profiles.read() == {}


def test_session_selection_expiry_and_closure(service, opened):
    with pytest.raises(ServiceError) as error:
        service.sessions.info("")
    assert error.value.code == "SESSION_REQUIRED"
    with pytest.raises(ServiceError) as error:
        service.sessions.info("missing")
    assert error.value.code == "SESSION_NOT_FOUND"
    service.sessions._sessions[opened].last_used = 0
    with pytest.raises(ServiceError) as error:
        service.sessions.info(opened)
    assert error.value.code == "SESSION_EXPIRED"
    another = service.sessions.open("second")["session_id"]
    service.sessions.close(another)
    with pytest.raises(ServiceError) as error:
        service.sessions.info(another)
    assert error.value.code == "SESSION_NOT_FOUND"


def test_multiple_accounts_concurrently(service):
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        opened = list(pool.map(service.sessions.open, ["first", "second"]))
        assert {item["account"] for item in opened} == {"111111111111", "222222222222"}
        assert len({item["session_id"] for item in opened}) == 2
        results = list(pool.map(service.sessions.info, [item["session_id"] for item in opened]))
    assert {item["account"] for item in results} == {"111111111111", "222222222222"}


def test_session_limit_and_active_close(service, opened):
    service.sessions.settings = Settings(max_sessions=1)
    with pytest.raises(ServiceError) as error:
        service.sessions.open("second")
    assert error.value.code == "SESSION_LIMIT"
    with service.sessions.use(opened), pytest.raises(ServiceError) as error:
        service.sessions.close(opened)
    assert error.value.code == "SESSION_BUSY"


def test_builtin_assume_role_refresh_and_isolation(profile_files, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-access-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret-key")
    monkeypatch.setenv("AWS_PROFILE", "ambient-profile")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://must-not-be-used.invalid")
    path = profile_files / "config"
    path.write_text(
        path.read_text().replace("region=eu-west-1", "duration_seconds=1800\nregion=eu-west-1", 1)
    )
    original = botocore.session.Session.create_client
    calls = []
    issued = []

    def client_factory(core, service, **kwargs):
        client = original(core, service, **kwargs)
        assert "must-not-be-used" not in client.meta.endpoint_url
        if kwargs.get("aws_access_key_id"):
            assert kwargs["aws_access_key_id"] == SOURCE_KEY
            assert kwargs["aws_secret_access_key"] == SOURCE_SECRET
            assert core.get_component("credential_provider").providers[0].METHOD == "assume-role"
            number = len(issued) + 1
            creds = {
                "AccessKeyId": "ASIA" + str(number) * 16,
                "SecretAccessKey": f"refreshed-secret-{number}",
                "SessionToken": f"refreshed-token-{number}",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            }
            issued.append(creds)
            stub = Stubber(client)
            stub.add_response(
                "assume_role",
                {
                    "Credentials": creds,
                    "AssumedRoleUser": {
                        "AssumedRoleId": "id:test",
                        "Arn": "arn:aws:sts::111111111111:assumed-role/ReadOnly/test",
                    },
                },
                {
                    "RoleArn": "arn:aws:iam::111111111111:role/ReadOnly",
                    "RoleSessionName": ANY,
                    "DurationSeconds": 1800,
                },
            )
            calls.append(stub)
            stub.activate()
        elif service == "sts":
            stub = Stubber(client)
            stub.add_response(
                "get_caller_identity",
                {
                    "Account": "111111111111",
                    "Arn": "arn:aws:sts::111111111111:assumed-role/ReadOnly/test",
                    "UserId": "id",
                },
            )
            calls.append(stub)
            stub.activate()
        return client

    monkeypatch.setattr(botocore.session.Session, "create_client", client_factory)
    monkeypatch.setattr(sessions, "assumed_session", assumed_session)
    redactor = Redactor()
    manager = Sessions(Settings(), Profiles(redactor, profile_files), redactor)
    first = manager.open("first")
    with manager.use(first["session_id"]) as active:
        provider = active.sdk._session.get_component("credential_provider").get_provider(
            "assume-role"
        )
        assert len(active.sdk._session.get_component("credential_provider").providers) == 1
        provider.cache.clear()
        active.sdk.get_credentials()._expiry_time = datetime.now(UTC) - timedelta(seconds=1)
    with manager.use(first["session_id"]):
        pass
    assert len(issued) == 2
    for creds in issued:
        for name in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
            assert redactor.text("prefix " + creds[name]) == "prefix " + REDACTED
    for stub in calls:
        stub.assert_no_pending_responses()
