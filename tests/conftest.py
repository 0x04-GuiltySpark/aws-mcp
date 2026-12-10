"""Synthetic accounts and SDK stubs; no production credentials or AWS traffic."""

from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber

from server import Service
from src import sessions
from src.configuration import Profiles, Settings
from src.security import Redactor

SOURCE_KEY = "AKIA" + "S" * 16
SOURCE_SECRET = "source-secret-" + "s" * 30
ASSUMED_KEY = "ASIA" + "A" * 16
ASSUMED_SECRET = "assumed-secret-" + "a" * 30
ASSUMED_TOKEN = "assumed-session-token-" + "t" * 30


def write_profiles(directory: Path):
    directory.mkdir(exist_ok=True)
    (directory / "config").write_text(
        "[profile first]\nrole_arn=arn:aws:iam::111111111111:role/ReadOnly\nsource_profile=source\nregion=eu-west-1\n"
        "[profile second]\nrole_arn=arn:aws:iam::222222222222:role/ReadOnly\nsource_profile=source\nregion=eu-west-1\n"
    )
    (directory / "credentials").write_text(
        f"[source]\naws_access_key_id={SOURCE_KEY}\naws_secret_access_key={SOURCE_SECRET}\n"
    )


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
def profile_files(tmp_path):
    directory = tmp_path / "aws"
    write_profiles(directory)
    return directory


@pytest.fixture
def service(tmp_path, profile_files, monkeypatch):
    monkeypatch.setattr(sessions, "assumed_session", stubbed_session)
    directory = tmp_path / "exports"
    directory.mkdir(mode=0o700)
    redactor = Redactor()
    profiles = Profiles(redactor, profile_files)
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
