"""Credential redaction shared by tool results, exports and application logging."""

import base64
import copy
import json
import logging
import re
import sys
from datetime import date, datetime
from threading import RLock

REDACTED = "[REDACTED]"
# Exact credential names: continuation tokens and ordinary resource data remain useful.
CREDENTIAL_FIELDS = {
    "accesskeyid",
    "secretaccesskey",
    "sessiontoken",
    "securitytoken",
    "awsaccesskeyid",
    "awssecretaccesskey",
    "awssessiontoken",
    "awssecuritytoken",
    "credentials",
    "authorization",
    "password",
    "clientsecret",
    "privatekey",
    "secretkey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
}


class Redactor:
    def __init__(self):
        self._values = set()
        self._lock = RLock()

    def register(self, *values):
        with self._lock:
            self._values.update(value for value in values if isinstance(value, str) and value)

    def credentials(self, credentials):
        frozen = credentials.get_frozen_credentials()
        self.register(frozen.access_key, frozen.secret_key, frozen.token)

    def known(self, value: str) -> str:
        """Replace registered values only, leaving markup and ordinary text unchanged."""
        with self._lock:
            values = sorted(self._values, key=len, reverse=True)
        for secret in values:
            value = value.replace(secret, REDACTED)
        return value

    def text(self, value: str) -> str:
        value = self.known(value)
        # Protect recognisable authentication assignments in exception/log strings too.
        names = "|".join(sorted(CREDENTIAL_FIELDS, key=len, reverse=True))
        return re.sub(
            rf"(?i)([\"']?(?:{names})[\"']?\s*[:=]\s*)([\"'])(.*?)\2",
            lambda match: match[1] + match[2] + REDACTED + match[2],
            value,
        )

    def data(self, value):
        if isinstance(value, dict):
            result = {}
            for key, item in value.items():
                field = re.sub(r"[_\-]", "", str(key)).lower()
                result[self.text(str(key))] = (
                    REDACTED if field in CREDENTIAL_FIELDS else self.data(item)
                )
            return result
        if isinstance(value, list | tuple):
            return [self.data(item) for item in value]
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, datetime | date):
            return value.isoformat()
        if isinstance(value, bytes | bytearray):
            raw = bytes(value)
            try:
                raw = self.encode(json.loads(raw))
            except (ValueError, UnicodeError):
                with self._lock:
                    values = sorted(self._values, key=len, reverse=True)
                for secret in values:
                    raw = raw.replace(secret.encode(), REDACTED.encode())
            return {"encoding": "base64", "data": base64.b64encode(raw).decode("ascii")}
        return value

    def encode(self, value) -> bytes:
        return json.dumps(self.data(value), ensure_ascii=False, separators=(",", ":")).encode()


class SafeFormatter(logging.Formatter):
    def __init__(self, redactor: Redactor):
        super().__init__("%(asctime)s %(levelname)s %(name)s %(message)s")
        self.redactor = redactor

    def format(self, record):
        record = copy.copy(record)
        if isinstance(record.args, dict):
            record.args = self.redactor.data(record.args)
        elif isinstance(record.args, tuple):
            record.args = tuple(self.redactor.data(item) for item in record.args)
        return self.redactor.text(super().format(record))


def configure_logging(redactor: Redactor):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(SafeFormatter(redactor))
    handler.addFilter(lambda record: not record.name.startswith(("boto3", "botocore", "urllib3")))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO)
    for name in ("boto3", "botocore", "urllib3", "httpx", "httpcore", "mcp", "uvicorn"):
        logger = logging.getLogger(name)
        logger.handlers.clear()
        logger.propagate = True
        logger.setLevel(logging.WARNING)
    # SDK wire logging is never needed for this service, including on failed requests.
    for name in ("boto3", "botocore", "urllib3"):
        logging.getLogger(name).disabled = True
