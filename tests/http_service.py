"""Subprocess fixture running the real HTTP service with synthetic SDK responses."""

import sys
from pathlib import Path

import boto3
import uvicorn
from botocore.stub import Stubber

from server import Service, create_app, create_vault_client
from src import sessions
from src.configuration import Profiles, Settings
from src.security import Redactor, configure_logging

ASSUMED_KEY = "ASIA" + "A" * 16
ASSUMED_SECRET = "assumed-secret-" + "a" * 30
ASSUMED_TOKEN = "assumed-session-token-" + "t" * 30


def _stubbed_session(profile, settings):
    sdk = boto3.Session(
        aws_access_key_id=ASSUMED_KEY,
        aws_secret_access_key=ASSUMED_SECRET,
        aws_session_token=ASSUMED_TOKEN,
        region_name="eu-west-1",
    )
    account = profile.role["role_arn"].split(":")[4]
    client = sdk.client("sts")
    stub = Stubber(client)
    for _ in range(2):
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


port = int(sys.argv[2])
redactor = Redactor()
configure_logging(redactor)
sessions.assumed_session = _stubbed_session
service = Service(
    Settings(export_dir=Path(sys.argv[1])),
    Profiles(redactor, create_vault_client(redactor)),
    redactor,
)
uvicorn.run(
    create_app(service, port=port),
    host="127.0.0.1",
    port=port,
    log_config=None,
    access_log=False,
)
