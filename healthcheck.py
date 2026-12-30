"""Container health check for whichever service this container runs."""

import os
from urllib.request import urlopen

PORTS = (os.environ.get("AWS_MCP_PORT") or "8000", os.environ.get("AWS_ADMIN_UI_PORT") or "8001")


def healthy(port: str) -> bool:
    try:
        urlopen(f"http://127.0.0.1:{port}/health", timeout=2).close()
    except OSError:
        return False
    return True


if __name__ == "__main__":
    raise SystemExit(0 if any(healthy(port) for port in PORTS) else 1)
