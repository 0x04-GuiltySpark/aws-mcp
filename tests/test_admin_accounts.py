"""Access key and profile screens, through to what an MCP service receives."""

import copy
import logging

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError

from src import sessions
from src.admin import accounts
from src.admin.accounts import CheckFailed, verify_profile, verify_source
from src.configuration import Profiles, ServiceError, parse_payload
from src.security import Redactor
from tests.admin_fixture import AdminInterface
from tests.conftest import SOURCE_KEY, SOURCE_SECRET, account_payload

NEW_KEY = "AKIA" + "N" * 16
NEW_SECRET = "new-secret-" + "n" * 30
ROLE = "arn:aws:iam::333333333333:role/Audit"


@pytest.fixture
def checks(monkeypatch):
    """Record live checks and let a test make them fail."""
    state = {"calls": [], "error": None}

    def check(value, *rest):
        state["calls"].append(value)
        if state["error"]:
            raise CheckFailed(state["error"])
        return "arn:aws:iam::111111111111:user/reader"

    monkeypatch.setattr(accounts, "verify_source", check)
    monkeypatch.setattr(accounts, "verify_profile", check)
    return state


def test_first_account_reaches_an_mcp_service(tmp_path, checks, caplog):
    caplog.set_level(logging.INFO, "admin")
    admin = AdminInterface(tmp_path, None)
    assert "Connect your first AWS account" in admin.browser.get("/").text
    added = admin.submit(
        "/sources/new", name="audit", aws_access_key_id=NEW_KEY, aws_secret_access_key=NEW_SECRET
    )
    assert added.status_code == 303
    added = admin.submit(
        "/profiles/new", name="prod", source="audit", role_arn=ROLE, region="eu-west-2"
    )
    assert added.status_code == 303 and len(checks["calls"]) == 2
    profile = Profiles(Redactor(), admin.pull_client()).read()["prod"]
    assert (profile.role["role_arn"], profile.role["region"]) == (ROLE, "eu-west-2")
    assert NEW_SECRET.encode() not in (tmp_path / "vault.enc").read_bytes()
    assert "action=add_profile item=prod result=ok" in caplog.text


def test_saved_credentials_never_reach_a_page(admin_ui, checks):
    for path in (
        "/",
        "/vault",
        "/sources/replace?name=source",
        "/profiles/edit?name=first",
        "/profiles/new?source=source",
    ):
        page = admin_ui.browser.get(path)
        assert page.status_code == 200
        assert SOURCE_KEY not in page.text and SOURCE_SECRET not in page.text
    assert "AKIA••••SSSS" in admin_ui.browser.get("/").text


@pytest.mark.parametrize("mode,status", [("test", 422), ("save", 303)])
def test_failed_check_saves_nothing_unless_testing_is_skipped(admin_ui, checks, mode, status):
    checks["error"] = "AWS said no."
    before = admin_ui.vault.read().digest
    response = admin_ui.submit(
        "/sources/replace?name=source",
        aws_access_key_id=NEW_KEY,
        aws_secret_access_key=NEW_SECRET,
        mode=mode,
    )
    assert response.status_code == status
    assert (admin_ui.vault.read().digest == before) is (mode == "test")
    assert ("AWS said no." in response.text) is (mode == "test")
    assert NEW_SECRET not in response.text
    # Rejected values are not credentials, so they must not affect later pages.
    assert (admin_ui.redactor.known(NEW_SECRET) == NEW_SECRET) is (mode == "test")


def test_field_errors_keep_other_values_but_not_secrets(admin_ui, checks):
    response = admin_ui.submit(
        "/profiles/new", name="prod", source="source", role_arn="<b>bad</b>", region="eu-west-2"
    )
    assert response.status_code == 422 and not checks["calls"]
    assert "Role ARN must be" in response.text and 'value="eu-west-2"' in response.text
    assert "<b>bad" not in response.text and "&lt;b&gt;bad" in response.text
    response = admin_ui.submit(
        "/sources/new", name="x", aws_access_key_id="bad", aws_secret_access_key=NEW_SECRET
    )
    assert response.status_code == 422 and NEW_SECRET not in response.text


def test_names_cannot_silently_replace_existing_entries(admin_ui, checks):
    before = admin_ui.vault.read().digest
    for path, fields in (
        ("/sources/new", {"name": "source", "aws_access_key_id": NEW_KEY}),
        ("/profiles/new", {"name": "first", "source": "source", "role_arn": ROLE}),
    ):
        response = admin_ui.submit(path, **fields)
        assert response.status_code == 422 and "already uses this name" in response.text
    assert admin_ui.vault.read().digest == before


def test_edit_updates_only_the_chosen_profile(admin_ui, checks):
    before = copy.deepcopy(admin_ui.vault.read().payload["profiles"]["second"])
    response = admin_ui.submit(
        "/profiles/edit?name=first",
        source="source",
        role_arn=ROLE,
        region="us-east-1",
        duration_seconds="1800",
        role_session_name="mcp",
    )
    assert response.status_code == 303
    saved = admin_ui.vault.read().payload["profiles"]
    assert saved["first"]["duration_seconds"] == 1800 and saved["first"]["role_arn"] == ROLE
    assert saved["second"] == before


def test_key_in_use_cannot_be_deleted(admin_ui):
    assert admin_ui.submit("/sources/delete?name=source").status_code == 303
    assert "source" in admin_ui.vault.read().payload["sources"]
    assert "still in use" in admin_ui.browser.get("/").text


def test_verified_badge_is_dropped_when_the_key_changes(admin_ui, checks):
    admin_ui.submit("/profiles/test?name=first")
    assert "Verified" in admin_ui.browser.get("/").text
    admin_ui.submit(
        "/sources/replace?name=source",
        aws_access_key_id=NEW_KEY,
        aws_secret_access_key=NEW_SECRET,
        mode="save",
    )
    assert "Verified" not in admin_ui.browser.get("/").text


def test_entries_from_newer_versions_survive_changes(admin_ui, checks):
    future = {"type": "future", "detail": 1}
    admin_ui.vault.update(
        admin_ui.vault.read().digest,
        lambda current: current | {"sources": current["sources"] | {"later": future}},
    )
    assert "Managed by a newer version" in admin_ui.browser.get("/").text
    assert admin_ui.submit("/profiles/delete?name=first").status_code == 303
    assert admin_ui.vault.read().payload["sources"]["later"] == future


@pytest.mark.parametrize(
    "error,message",
    [
        (ClientError({"Error": {"Code": "AccessDenied"}}, "AssumeRole"), "trusts this IAM user"),
        (ClientError({"Error": {"Code": "SignatureDoesNotMatch"}}, "X"), "does not match"),
        (ClientError({"Error": {"Code": "Throttling"}}, "X"), "limiting requests"),
        (ClientError({"Error": {"Code": "<b>", "Message": "private"}}, "X"), "unexpected error"),
        (EndpointConnectionError(endpoint_url="https://private"), "could not be reached"),
        (ServiceError("IDENTITY_MISMATCH", "Unexpected role."), "Unexpected role."),
    ],
)
def test_aws_failures_become_safe_guidance(monkeypatch, error, message):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(sessions, "source_identity", fail)
    monkeypatch.setattr(sessions, "credential_session", fail)
    payload = account_payload()
    for check in (
        lambda: verify_source(payload["sources"]["source"], "eu-west-1"),
        lambda: verify_profile(parse_payload(payload, Redactor())["first"]),
    ):
        with pytest.raises(CheckFailed, match=message) as failure:
            check()
        assert "private" not in str(failure.value)
