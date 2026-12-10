"""Subprocess fixture running the real HTTP service with synthetic SDK responses."""

import sys
from pathlib import Path

import uvicorn

from server import Service, create_app
from src import sessions
from src.configuration import Profiles, Settings
from src.security import Redactor, configure_logging
from tests.conftest import stubbed_session

port = int(sys.argv[3])
redactor = Redactor()
configure_logging(redactor)
sessions.assumed_session = stubbed_session
service = Service(
    Settings(export_dir=Path(sys.argv[2])), Profiles(redactor, Path(sys.argv[1])), redactor
)
service.profiles.read()
uvicorn.run(
    create_app(service, port=port),
    host="127.0.0.1",
    port=port,
    log_config=None,
    access_log=False,
)
