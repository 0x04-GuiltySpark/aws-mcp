"""Synthetic accounts and SDK stubs; no production credentials or AWS traffic."""

from pathlib import Path
from types import SimpleNamespace

import boto3
import pytest
from botocore.stub import Stubber

from server import Service
from src import sessions
from src.configuration import ENV_PREFIX, SERVICE, Profiles, Settings
from src.security import Redactor
from src.vault import Vault
from tests.admin_fixture import SHARED_SECRET, VAULT_KEY, Accounts, AdminInterface, serve_vault

SOURCE_KEY = "AKIA" + "S" * 16
SOURCE_SECRET = "source-secret-" + "s" * 30
ASSUMED_KEY = "ASIA" + "A" * 16
ASSUMED_SECRET = "assumed-secret-" + "a" * 30
ASSUMED_TOKEN = "assumed-session-token-" + "t" * 30


def account_payload():
    return {
        "schema_version": 1,
        "sources": {
            "source": {
                "type": "iam_static_key",
                "aws_access_key_id": SOURCE_KEY,
                "aws_secret_access_key": SOURCE_SECRET,
            }
        },
        "profiles": {
            name: {
                "type": "assume_role",
                "source": "source",
                "role_arn": f"arn:aws:iam::{account}:role/ReadOnly",
                "region": "eu-west-1",
            }
            for name, account in (("first", "111111111111"), ("second", "222222222222"))
        },
    }


def stubbed_session(profile, settings):
    sdk = boto3.Session(
        aws_access_key_id=ASSUMED_KEY,
        aws_secret_access_key=ASSUMED_SECRET,
        aws_session_token=ASSUMED_TOKEN,
        region_name="eu-west-1",
    )
    account = profile.role["role_arn"].split(":")[4]
    client = sdk.client("sts")
    stub = Stubber(client)
    stub.add_response(
        "get_caller_identity",
        {
            "Account": account,
            "Arn": f"arn:aws:sts::{account}:assumed-role/ReadOnly/test",
            "UserId": "test",
        },
    )
    stub.add_response(
        "get_caller_identity",
        {
            "Account": account,
            "Arn": f"arn:aws:sts::{account}:assumed-role/ReadOnly/test",
            "UserId": "test",
        },
    )
    stub.activate()
    original = sdk.client
    sdk.client = lambda service, **kwargs: (
        client if service == "sts" else original(service, **kwargs)
    )
    return sdk


@pytest.fixture
def accounts():
    return Accounts(account_payload())


@pytest.fixture
def admin(tmp_path):
    """A running pull endpoint, its vault and the settings an MCP service needs to use it."""
    directory = tmp_path / "data"
    directory.mkdir(mode=0o700)
    vault = Vault(SERVICE, VAULT_KEY, directory)
    vault.update("", lambda current: account_payload())
    with serve_vault(vault) as url:
        yield SimpleNamespace(
            vault=vault,
            environment={
                f"{ENV_PREFIX}_ADMIN_URL": url,
                f"{ENV_PREFIX}_SHARED_SECRET": SHARED_SECRET.hex(),
            },
        )


@pytest.fixture
def admin_ui(tmp_path):
    directory = tmp_path / "admin-data"
    directory.mkdir(mode=0o700)
    return AdminInterface(directory, account_payload())


@pytest.fixture
def service(tmp_path, accounts, monkeypatch):
    monkeypatch.setattr(sessions, "assumed_session", stubbed_session)
    directory = tmp_path / "exports"
    directory.mkdir(mode=0o700)
    redactor = Redactor()
    profiles = Profiles(redactor, accounts.client())
    settings = Settings(export_dir=directory, client_export_dir=Path("/exports/aws-mcp"))
    instance = Service(settings, profiles, redactor)
    yield instance
    for metadata in instance.sessions.list():
        instance.sessions.close(metadata["session_id"])
    instance.exports.close()


@pytest.fixture
def opened(service):
    return service.sessions.open("first")["session_id"]


def s3_stub(service, session_id):
    with service.sessions.use(session_id) as session:
        client = service.sessions.client(session, "s3", "eu-west-1")
    return Stubber(client)
