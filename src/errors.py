"""Explain AWS failures to MCP clients."""

import math
import re
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from botocore.exceptions import ClientError

# LimitExceededException is left out because many services use it for resource quotas.
RATE_LIMIT_CODES = {
    "BandwidthLimitExceeded",
    "EC2ThrottledException",
    "ProvisionedThroughputExceededException",
    "RequestLimitExceeded",
    "RequestThrottled",
    "RequestThrottledException",
    "SlowDown",
    "ThrottledException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
}


def retry_after(headers) -> int | None:
    """Return the seconds a provider asked callers to wait, sent as a number or a date."""
    value = (headers.get("retry-after") or "").strip()
    if re.fullmatch(r"[0-9]{1,6}", value):
        return int(value)
    try:
        return max(0, math.ceil((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds()))
    except (ValueError, TypeError):
        return None


def wait_advice(seconds: int | None) -> str:
    if seconds is None:
        return "Wait at least a minute before sending more requests, and longer if this repeats."
    return f"Wait at least {seconds} seconds before sending more requests."


def aws_failure(error: ClientError) -> dict:
    reason = error.response.get("Error", {})
    metadata = error.response.get("ResponseMetadata", {})
    status = metadata.get("HTTPStatusCode")
    details = {
        "code": "AWS_ERROR",
        "aws_code": reason.get("Code"),
        "message": reason.get("Message") or f"AWS refused the request with HTTP status {status}.",
        "request_id": metadata.get("RequestId"),
        "http_status": status,
    }
    seconds = retry_after(metadata.get("HTTPHeaders", {}))
    if seconds is not None:
        details["retry_after_seconds"] = seconds
    if status == 429 or reason.get("Code") in RATE_LIMIT_CODES:
        details |= {
            "code": "RATE_LIMITED",
            "message": f"AWS is limiting requests and refused this one. {wait_advice(seconds)}",
            "aws_message": reason.get("Message"),
        }
    return details
