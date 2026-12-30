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
    InvalidEntry,
    Profiles,
    ServiceError,
    Settings,
    parse_bool,
    parse_client_export_dir,
    parse_payload,
)
from src.security import REDACTED, Redactor
from src.sessions import Sessions, assumed_session
from tests.conftest import SOURCE_KEY, SOURCE_SECRET, account_payload


@pytest.mark.parametrize(
    "raw,expected", [("8000", 8000), (" 7014 ", 7014), ("1", 1), ("65535", 65535)]
)
def test_parse_port_accepts_valid_ports(raw, expected):
    assert parse_port(raw) == expected


@pytest.mark.parametrize("raw", ["", "0", "65536", "-1", "abc", "8000.0"])
def test_parse_port_rejects_invalid_ports(raw):
    with pytest.raises(ValueError, match="AWS_MCP_PORT"):
        parse_port(raw)


def test_parse_allowed_hosts_and_client_export_dir():
    hosts, origins = parse_allowed_hosts(8000, "aws, custom-host:9000, ")
    assert "aws:8000" in hosts and "custom-host:9000" in hosts
    assert "http://aws:8000" in origins and "http://custom-host:9000" in origins
    assert parse_client_export_dir("") == EXPORT_DIR
    assert parse_client_export_dir("/exports/aws-mcp") == Path("/exports/aws-mcp")
    for invalid in ("relative/path", "/exports/../secret"):
        with pytest.raises(ValueError, match="AWS_MCP_CLIENT_EXPORT_DIR"):
            parse_client_export_dir(invalid)


def test_parse_bool_and_file_export_env(monkeypatch):
    assert parse_bool("", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True) is True
    assert parse_bool("true", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=False) is True
    assert parse_bool(" FALSE ", env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True) is False
    for invalid in ("1", "0", "yes", "off"):
        with pytest.raises(ValueError, match="AWS_MCP_ENABLE_FILE_EXPORT"):
            parse_bool(invalid, env_var="AWS_MCP_ENABLE_FILE_EXPORT", default=True)
    monkeypatch.setenv("AWS_MCP_ENABLE_FILE_EXPORT", "false")
    assert Settings.from_env().enable_file_export is False


def test_profile_discovery_and_source_rejection(accounts):
    profiles = Profiles(Redactor(), accounts.client())
    assert set(profiles.read()) == {"first", "second"}
    for name in ("", "default", "source", "unknown"):
        with pytest.raises(ServiceError, match="eligible named profile"):
            profiles.select(name)


@pytest.mark.parametrize(
    "section,name,change",
    [
        ("profiles", "first", {"mfa_serial": "private-value"}),
        ("profiles", "first", {"source": "missing"}),
        ("profiles", "first", {"source": ["private-value"]}),
        ("profiles", "first", {"role_arn": "private-value"}),
        ("profiles", "first", {"region": "private-value"}),
        ("profiles", "first", {"duration_seconds": 899}),
        ("profiles", "first", {"duration_seconds": "3600"}),
        ("profiles", "first", {"role_session_name": "private value"}),
        ("sources", "source", {"aws_access_key_id": "ASIA" + "S" * 16}),
        ("sources", "source", {"aws_secret_access_key": "private value"}),
        ("sources", "source", {"aws_session_token": "private-value"}),
    ],
)
def test_malformed_entries_are_rejected_without_their_values(section, name, change):
    payload = account_payload()
    payload[section][name] |= change
    with pytest.raises(InvalidEntry) as error:
        parse_payload(payload, Redactor())
    assert name in str(error.value)
    assert "private" not in str(error.value) and "ASIAS" not in str(error.value)


def test_unknown_types_do_not_hide_supported_profiles():
    payload = account_payload()
    payload["sources"]["later"] = {"type": "future", "anything": 1}
    payload["profiles"]["later"] = {"type": "future"}
    payload["profiles"]["second"]["source"] = "later"
    assert set(parse_payload(payload, Redactor())) == {"first"}


def test_changes_are_pulled_and_unused_source_values_are_redacted(accounts):
    redactor = Redactor()
    profiles = Profiles(redactor, accounts.client())
    accounts.payload["profiles"].pop("second")
    accounts.payload["sources"]["unused"] = {
        "type": "iam_static_key",
        "aws_access_key_id": "AKIA" + "U" * 16,
        "aws_secret_access_key": "unused-" + "u" * 30,
    }
    assert set(profiles.read()) == {"first"}
    text = " ".join((SOURCE_KEY, SOURCE_SECRET, "AKIA" + "U" * 16, "unused-" + "u" * 30))
    assert redactor.text(text) == " ".join([REDACTED] * 4)
    accounts.payload["profiles"].clear()
    available, warnings = profiles.load()
    assert available == {} and warnings[0]["code"] == "VAULT_EMPTY"


def test_source_and_profile_may_share_a_name():
    payload = account_payload()
    payload["sources"]["first"] = payload["sources"].pop("source")
    for entry in payload["profiles"].values():
        entry["source"] = "first"
    profile = parse_payload(payload, Redactor())["first"]
    # A name collision would leave the SDK without a role to assume, and so no credentials.
    credentials = assumed_session(profile, Settings()).get_credentials()
    assert credentials is not None and credentials.method == "assume-role"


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


def test_builtin_assume_role_refresh_and_isolation(accounts, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-access-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret-key")
    monkeypatch.setenv("AWS_PROFILE", "ambient-profile")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "http://must-not-be-used.invalid")
    accounts.payload["profiles"]["first"]["duration_seconds"] = 1800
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
    manager = Sessions(Settings(), Profiles(redactor, accounts.client()), redactor)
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
