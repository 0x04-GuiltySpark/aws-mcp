"""Admin service: a web interface for managing accounts and an API for MCP services."""

import logging

import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol

from src.admin.auth import AdminSettings
from src.admin.ui import create_app
from src.configuration import SERVICE, InvalidEntry, empty_payload, parse_payload
from src.keys import SettingError
from src.security import Redactor, configure_logging
from src.vault import Vault, VaultError

logger = logging.getLogger("admin")


class TimedProtocol(H11Protocol):
    """Close connections that do not send complete request headers in time.

    Uvicorn only times out connections that are idle after a response, so clients could otherwise
    hold connections open without signing in.
    """

    header_timeout = 10
    _header_timer = None

    def _await_request(self) -> None:
        self._cancel_timer()
        self._header_timer = self.loop.call_later(self.header_timeout, self._expire, self.cycle)

    def _cancel_timer(self) -> None:
        if self._header_timer is not None:
            self._header_timer.cancel()

    def _expire(self, previous) -> None:
        # Uvicorn replaces cycle once a new request's headers are complete.
        if self.cycle is previous and not self.transport.is_closing():
            self.transport.close()

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        self._await_request()

    def on_response_complete(self) -> None:
        self._await_request()
        super().on_response_complete()

    def connection_lost(self, exc) -> None:
        self._cancel_timer()
        super().connection_lost(exc)


def server_config(app, port: int) -> uvicorn.Config:
    return uvicorn.Config(
        app,
        host="0.0.0.0",
        port=port,
        http=TimedProtocol,
        log_config=None,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        timeout_graceful_shutdown=10,
    )


def main():
    redactor = Redactor()
    configure_logging(redactor)
    try:
        settings = AdminSettings.from_env(redactor)
        vault = Vault(SERVICE, settings.vault_key)
        vault.check_writable()
        payload = vault.read().payload
        parse_payload(empty_payload() if payload is None else payload, redactor)
    except (SettingError, VaultError, InvalidEntry) as error:
        logger.error("Admin service startup failed: %s", error)
        raise SystemExit(1) from None
    logger.info(
        "Admin service started: port=%d vault=%s",
        settings.port,
        "empty" if payload is None else f"revision {payload.get('revision')}",
    )
    app = create_app(settings, vault, redactor)
    uvicorn.Server(server_config(app, settings.port)).run()


if __name__ == "__main__":
    main()
