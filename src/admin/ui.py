"""Shared shell for the admin user interface: HTTP protections, sign-in and page layout."""

import asyncio
import copy
import functools
import hashlib
import hmac
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from starlette.applications import Starlette
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from src.admin.auth import AdminSession, AdminSessions, AdminSettings, LoginLimiter, RepeatedWarning
from src.admin.bodies import BodyRejected, read_body
from src.admin.branding import LOGIN_DETAIL, LOGIN_TITLE
from src.admin.icons import icon
from src.admin.markup import Markup, h, join
from src.admin.pull import health, pull_route
from src.configuration import ENV_PREFIX, SERVICE, InvalidEntry, empty_payload, parse_payload
from src.security import Redactor
from src.transfer import PULL_PATH
from src.vault import Snapshot, Vault, VaultConflict, VaultError

BODY_MAX_BYTES = 512 * 1024
STATIC_DIRECTORY = Path(__file__).parent / "static"
STATIC_TYPES = {"admin.css": "text/css", "theme.css": "text/css", "admin.js": "text/javascript"}
SECURITY_HEADERS = [
    (
        b"content-security-policy",
        b"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        b"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    ),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    # Browsers send "Origin: null" with forms under no-referrer, which the origin check rejects.
    (b"referrer-policy", b"same-origin"),
    (b"cache-control", b"no-store"),
]
logger = logging.getLogger("admin")


class CheckFailed(Exception):
    """A live credential test failed. The message is safe to show."""


@dataclass(frozen=True)
class Check:
    fingerprint: str
    passed: bool
    message: str
    at: str


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def ago(value: str | None) -> str:
    try:
        seconds = (datetime.now(UTC) - datetime.fromisoformat(value)).total_seconds()
    except (TypeError, ValueError):
        return "at an unknown time"
    if seconds < 60:
        return "just now"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = int(seconds // size)
            return f"{count} {unit}{'' if count == 1 else 's'} ago"
    return "just now"


def link(path: str, **query) -> str:
    return f"{path}?{urlencode(query)}" if query else path


class Guard:
    """Check hosts, origins and body sizes before the application sees a request."""

    def __init__(self, app, settings: AdminSettings):
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "lifespan":
                await self.app(scope, receive, send)
            return

        async def protected_send(message):
            if message["type"] == "http.response.start":
                replaced = {name for name, _ in SECURITY_HEADERS}
                message["headers"] = [
                    item for item in message.get("headers", []) if item[0].lower() not in replaced
                ] + SECURITY_HEADERS
            await send(message)

        async def refuse(status: int, message: str):
            response = HTMLResponse(
                document("Request refused", message_page("Request refused", message)), status
            )
            await response(scope, receive, protected_send)

        request = Request(scope, receive)
        # Pulls carry their own proof and no cookies, so browser checks do not apply to them.
        if scope["path"] in ("/health", PULL_PATH):
            await self.app(scope, receive, protected_send)
            return
        hosts = request.headers.getlist("host")
        if len(hosts) != 1 or not self.settings.accepts_host(hosts[0]):
            await refuse(421, "This address is not in the service's list of allowed hosts.")
            return
        if request.method not in ("GET", "HEAD"):
            origins = request.headers.getlist("origin")
            try:
                same = len(origins) == 1 and urlsplit(origins[0]).netloc.lower() == hosts[0].lower()
            except ValueError:
                same = False
            if not same:
                await refuse(403, "The request did not come from this site.")
                return
            try:
                body = await read_body(request, BODY_MAX_BYTES)
            except BodyRejected as error:
                await refuse(error.status, str(error))
                return
            delivered = False

            async def replay():
                nonlocal delivered
                if delivered:
                    return await receive()
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}

            await self.app(scope, replay, protected_send)
            return
        await self.app(scope, receive, protected_send)


def document(title: str, *body, page_class: str = "") -> str:
    return "<!doctype html>" + h(
        "html",
        h(
            "head",
            h("meta", charset="utf-8"),
            h("meta", name="viewport", content="width=device-width, initial-scale=1"),
            h("meta", name="color-scheme", content="light dark"),
            h("title", f"{title} · {SERVICE}"),
            h("link", rel="icon", href="/static/favicon.svg", type="image/svg+xml"),
            h("link", rel="stylesheet", href="/static/admin.css"),
            h("link", rel="stylesheet", href="/static/theme.css"),
            h("script", src="/static/admin.js", defer=True),
        ),
        h("body", *body, class_=page_class or None),
        lang="en",
    )


def message_page(title: str, message: str) -> Markup:
    return h(
        "main",
        h("h1", title),
        h("p", message),
        h("p", h("a", "Go to accounts", href="/", class_="button secondary")),
        class_="message-page",
    )


def notice(kind: str, title: str, detail=None, *, live: bool = True) -> Markup:
    return h(
        "div",
        icon({"success": "check", "error": "alert", "warning": "alert"}.get(kind, "info")),
        h("div", h("strong", title), h("p", detail) if detail else None),
        class_=f"notice {kind}",
        role=("alert" if kind == "error" else "status") if live else None,
    )


def copyable(text: str, label: str = "Copy") -> Markup:
    return h(
        "div",
        h("pre", h("code", text), tabindex="0"),
        h("button", icon("copy"), h("span", label), type="button", class_="copy", hidden=True),
        class_="snippet",
    )


def identifier(value: str, label: str) -> Markup:
    return h("span", h("span", label), h("code", value), class_="identifier")


@dataclass
class Form:
    """Submitted text values and the errors to show beside them."""

    values: dict = field(default_factory=dict, repr=False)
    errors: dict = field(default_factory=dict)
    problem: Markup | None = None

    def control(
        self,
        name: str,
        label: str,
        *,
        hint=None,
        secret: bool = False,
        optional: bool = False,
        options: list | None = None,
        **attributes,
    ) -> Markup:
        error = self.errors.get(name)
        described = [f"{name}-hint"] if hint else []
        described += [f"{name}-error"] if error else []
        common = {
            "id": name,
            "name": name,
            "required": not optional,
            "aria_invalid": "true" if error else None,
            "aria_describedby": " ".join(described) or None,
        } | attributes
        value = "" if secret else self.values.get(name, "")
        if options is not None:
            field_control = h(
                "select",
                *(
                    h("option", text, value=choice, selected=choice == value)
                    for choice, text in options
                ),
                **common,
            )
        elif attributes.get("rows"):
            field_control = h("textarea", value, spellcheck="false", **common)
        else:
            field_control = h(
                "input",
                value=value or None,
                **({"type": "text", "spellcheck": "false", "autocomplete": "off"} | common),
            )
        if secret and not attributes.get("rows"):
            field_control = h(
                "span",
                field_control,
                h(
                    "button",
                    "Show",
                    type="button",
                    class_="reveal",
                    aria_controls=name,
                    hidden=True,
                ),
                class_="with-reveal",
            )
        return h(
            "div",
            h(
                "label",
                label,
                h("span", "Optional", class_="optional") if optional else None,
                for_=name,
            ),
            field_control,
            h("p", hint, id=f"{name}-hint", class_="hint") if hint else None,
            h("p", icon("alert"), error, id=f"{name}-error", class_="field-error")
            if error
            else None,
            class_="field",
        )


class Visit:
    """One signed-in request."""

    def __init__(self, ui: "AdminUI", request: Request, session: AdminSession, form):
        self.ui = ui
        self.request = request
        self.session = session
        self.form = form
        self.name = str(request.query_params.get("name", ""))

    def value(self, name: str) -> str:
        value = self.form.get(name, "") if self.form is not None else ""
        return value.strip() if isinstance(value, str) else ""

    async def upload(self, name: str) -> tuple[str, str]:
        """Return an uploaded file's name and text. Uploads stay in memory because of their size."""
        item = self.form.get(name) if self.form is not None else None
        if not isinstance(item, UploadFile):
            return "", ""
        return item.filename or "", (await item.read()).decode("utf-8", "replace")

    def notify(self, kind: str, title: str, detail: str | None = None) -> None:
        self.session.notices.append((kind, title, detail))

    def audit(self, action: str, item: str, result: str, revision=None) -> None:
        logger.info(
            "user=%s action=%s item=%s result=%s revision=%s",
            self.session.username,
            action,
            item,
            result,
            revision if revision is not None else "-",
        )

    def csrf_input(self) -> Markup:
        return h("input", type="hidden", name="csrf", value=self.session.csrf)

    def post_button(self, action: str, label, *, style="secondary", busy=None, title=None):
        return h(
            "form",
            self.csrf_input(),
            h(
                "button",
                label,
                type="submit",
                class_=f"button {style}",
                data_busy=busy,
                title=title,
            ),
            method="post",
            action=action,
            class_="inline-form",
        )

    def page(self, title: str, *content, status: int = 200, current: str = "") -> Response:
        notices = [notice(*item) for item in self.session.notices]
        self.session.notices.clear()

        def tab(path: str, label: str):
            return h("a", label, href=path, aria_current="page" if current == path else None)

        body = join(
            h("a", "Skip to content", href="#content", class_="skip"),
            h(
                "header",
                h(
                    "div",
                    h("a", icon("mark"), h("span", SERVICE), href="/", class_="brand"),
                    h("nav", tab("/", "Accounts"), tab("/vault", "Vault"), aria_label="Main"),
                    h(
                        "div",
                        h("span", self.session.username, class_="user"),
                        h(
                            "form",
                            self.csrf_input(),
                            h("button", "Sign out", type="submit", class_="button quiet"),
                            method="post",
                            action="/logout",
                        ),
                        class_="account",
                    ),
                    class_="bar",
                ),
                class_="top",
            ),
            h(
                "main",
                h("div", notices, class_="notices") if notices else None,
                *content,
                id="content",
                tabindex="-1",
            ),
        )
        return self.ui.html(document(title, body), status)

    def form_page(
        self,
        title: str,
        intro: str,
        form: Form,
        *fields,
        digest: str,
        aside=None,
        submit: str = "Test and save",
        untested: str | None = "Save without testing",
        busy: str = "Testing…",
        danger: bool = False,
        multipart: bool = False,
        status: int = 200,
        cancel: str = "/",
    ) -> Response:
        return self.page(
            title,
            h("a", icon("back"), "Accounts", href="/", class_="back"),
            h("div", h("h1", title), h("p", intro, class_="lead"), class_="heading"),
            h(
                "div",
                h(
                    "form",
                    form.problem,
                    self.csrf_input(),
                    h("input", type="hidden", name="digest", value=digest),
                    *fields,
                    h(
                        "div",
                        h(
                            "button",
                            submit,
                            type="submit",
                            name="mode",
                            value="test",
                            class_=f"button {'danger' if danger else 'primary'}",
                            data_busy=busy,
                        ),
                        h(
                            "button",
                            untested,
                            type="submit",
                            name="mode",
                            value="save",
                            class_="button secondary",
                            data_busy="Saving…",
                        )
                        if untested
                        else None,
                        h("a", "Cancel", href=cancel, class_="button quiet"),
                        class_="actions",
                    ),
                    method="post",
                    enctype="multipart/form-data" if multipart else None,
                    class_="editor",
                    data_guard=True,
                ),
                h("aside", aside, class_="guide") if aside else None,
                class_="form-layout" if aside else "form-layout single",
            ),
            status=status,
        )

    async def submit(
        self,
        form: Form,
        show: Callable[[Form, str, int], Response],
        change: Callable[[dict], None],
        *,
        action: str,
        item: str,
        saved_item: str | None = None,
        saved: str,
        labels: dict[str, str],
        test: Callable[[dict, dict], str] | None = None,
        tested: Callable[[dict, str], None] | None = None,
    ) -> Response:
        """Optionally test a change, save it, and explain anything that prevents that.

        Names are logged only after they pass validation, so item must already be trusted.
        """
        ui = self.ui
        detail = None
        try:
            payload, profiles = await ui.candidate(self.value("digest"), change)
            if test is not None and self.value("mode") != "save":
                detail = await ui.run_test(lambda: test(payload, profiles))
            snapshot = await ui.save(self.value("digest"), change)
        except InvalidEntry as error:
            message = str(error).split(": ", 1)[-1]
            if error.field in labels:
                message = message.replace(error.field, labels[error.field], 1)
                form.errors[error.field] = message[:1].upper() + message[1:]
                form.problem = notice("error", "Check the highlighted field")
            else:
                form.problem = notice("error", "These details cannot be saved", message)
            self.audit(action, item, "invalid")
            return show(form, self.value("digest"), 422)
        except VaultConflict:
            form.problem = conflict_notice()
            self.audit(action, item, "conflict")
            return show(form, (await ui.load())[0].digest, 409)
        except CheckFailed as error:
            form.problem = notice("error", "The test failed, so nothing was saved", str(error))
            self.audit(action, item, "test_failed")
            return show(form, self.value("digest"), 422)
        if detail is not None and tested is not None:
            tested(snapshot.payload, detail)
        self.audit(action, saved_item or item, "ok", snapshot.payload["revision"])
        self.notify("success", saved, detail)
        return RedirectResponse("/", 303)


class AdminUI:
    def __init__(
        self,
        settings: AdminSettings,
        vault: Vault,
        redactor: Redactor,
    ):
        self.settings = settings
        self.vault = vault
        self.redactor = redactor
        self.sessions = AdminSessions(settings.session_ttl)
        self.limiter = LoginLimiter()
        self.locked_warning = RepeatedWarning()
        self.checks: dict[tuple[str, str], Check] = {}
        self._testing = asyncio.Semaphore(2)

    # -- Vault access --

    async def load(self) -> tuple[Snapshot, dict]:
        """Return the vault and a copy of its payload, registering its credentials."""

        def read():
            snapshot = self.vault.read()
            payload = copy.deepcopy(snapshot.payload) or empty_payload()
            parse_payload(payload, self.redactor)
            return snapshot, payload

        return await asyncio.to_thread(read)

    async def save(self, digest: str, change: Callable[[dict], None]) -> Snapshot:
        """Validate and save a change. Rejected values are never added to the redactor."""

        def apply(current: dict | None) -> dict:
            payload = current or empty_payload()
            change(payload)
            parse_payload(payload, Redactor())
            return payload

        def write():
            snapshot = self.vault.update(digest, apply)
            parse_payload(snapshot.payload, self.redactor)
            return snapshot

        return await asyncio.to_thread(write)

    async def candidate(self, digest: str, change: Callable[[dict], None]) -> tuple[dict, dict]:
        """Return the changed payload and its profiles without saving them."""
        snapshot, payload = await self.load()
        if snapshot.digest != digest:
            raise VaultConflict("The vault changed after this page was loaded.")
        change(payload)
        return payload, parse_payload(payload, Redactor())

    # -- Live tests --

    async def run_test(self, action: Callable[[], str]) -> str:
        async with self._testing:
            return await asyncio.to_thread(action)

    @staticmethod
    def fingerprint(*entries) -> str:
        return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()

    def record(self, key: tuple[str, str], fingerprint: str, passed: bool, message: str) -> None:
        self.checks[key] = Check(fingerprint, passed, message, now_iso())

    def check_badge(self, key: tuple[str, str], fingerprint: str) -> Markup:
        check = self.checks.get(key)
        if check is None or check.fingerprint != fingerprint:
            return h("span", "Not tested yet", class_="check")
        if check.passed:
            return h("span", icon("check"), f"Verified {ago(check.at)}", class_="check passed")
        return h(
            "span",
            icon("alert"),
            f"Failed {ago(check.at)}",
            class_="check failed",
            title=check.message,
        )

    # -- Responses --

    def html(self, content: str, status: int = 200) -> Response:
        # Saved credentials are never rendered on purpose; mask any that reach a page.
        return HTMLResponse(self.redactor.known(content), status)

    def view(self, handler):
        """Require sign-in, and a CSRF token for changes, then call handler with a Visit."""

        @functools.wraps(handler)
        async def wrapped(request: Request) -> Response:
            session = self.sessions.get(request.cookies.get(self.settings.cookie_name, ""))
            if session is None:
                return RedirectResponse("/login", 303)
            form = None
            if request.method == "POST":
                form = await request.form()
                token = form.get("csrf", "")
                if not isinstance(token, str) or not hmac.compare_digest(
                    token.encode("utf-8", "replace"), session.csrf.encode()
                ):
                    raise HTTPException(403, "This form has expired. Go back and try again.")
            visit = Visit(self, request, session, form)
            try:
                return await handler(visit)
            except (VaultError, InvalidEntry) as error:
                logger.error("action=%s result=failed reason=%s", request.url.path, error)
                return visit.page(
                    "Vault problem",
                    h("div", h("h1", "The vault could not be used"), class_="heading"),
                    notice("error", str(error)),
                    status=503,
                )

        return wrapped

    async def show_error(self, request: Request, error: HTTPException) -> Response:
        titles = {403: "Request refused", 404: "Page not found", 405: "Not available"}
        title = titles.get(error.status_code, "Request failed")
        detail = error.detail if error.status_code == 403 else "There is nothing to show here."
        return self.html(document(title, message_page(title, detail)), error.status_code)

    async def show_failure(self, request: Request, error: Exception) -> Response:
        return self.html(
            document(
                "Something went wrong",
                message_page("Something went wrong", "Nothing was changed. Try again."),
            ),
            500,
        )

    # -- Sign-in --

    def login_page(self, problem: Markup | None = None, username="", status=200) -> Response:
        form = Form({"username": username})
        return self.html(
            document(
                "Sign in",
                h(
                    "main",
                    h(
                        "section",
                        h("div", icon("mark"), h("span", SERVICE), class_="brand"),
                        h(
                            "div",
                            icon("dial", class_="dial"),
                            h("p", LOGIN_TITLE, class_="statement"),
                            h("p", LOGIN_DETAIL),
                            class_="story",
                        ),
                        class_="login-story",
                    ),
                    h(
                        "section",
                        h(
                            "form",
                            h("h1", "Sign in"),
                            h(
                                "p",
                                "Use the username and password set for this service.",
                                class_="lead",
                            ),
                            problem,
                            form.control(
                                "username",
                                "Username",
                                autocomplete="username",
                                autocapitalize="none",
                                autofocus=not username,
                            ),
                            form.control(
                                "password",
                                "Password",
                                secret=True,
                                type="password",
                                autocomplete="current-password",
                                autofocus=bool(username),
                            ),
                            h(
                                "button",
                                "Sign in",
                                type="submit",
                                class_="button primary wide",
                                data_busy="Signing in…",
                            ),
                            method="post",
                            action="/login",
                        ),
                        class_="login-form",
                    ),
                    class_="login",
                ),
                page_class="login-page",
            ),
            status,
        )

    async def login(self, request: Request) -> Response:
        cookie = request.cookies.get(self.settings.cookie_name, "")
        if request.method != "POST":
            if self.sessions.get(cookie):
                return RedirectResponse("/", 303)
            # Sign-in returns here first, so a cookie the browser refused can be explained.
            lost = "signed-in" in request.query_params
            return self.login_page(COOKIE_LOST if lost and not cookie else None)
        form = await request.form()
        username, password = (
            value if isinstance(value, str) else ""
            for value in (form.get("username", ""), form.get("password", ""))
        )
        client = request.client.host if request.client else "unknown"
        wait = self.limiter.wait_seconds()
        if wait:
            self.locked_warning.log("action=sign_in client=%s result=locked", client)
            minutes = max(1, round(wait / 60))
            response = self.login_page(
                notice(
                    "error",
                    "Too many failed attempts",
                    f"Try again in about {minutes} minute{'' if minutes == 1 else 's'}.",
                ),
                status=429,
            )
            response.headers["Retry-After"] = str(wait)
            return response
        if not self.settings.accepts_login(username.strip(), password):
            self.limiter.failed()
            logger.warning("action=sign_in client=%s result=failed", client)
            return self.login_page(
                notice("error", "Username or password is incorrect"),
                username=username[:80],
                status=401,
            )
        self.limiter.succeeded()
        self.sessions.end(cookie)
        logger.info("user=%s action=sign_in client=%s result=ok", self.settings.username, client)
        response = RedirectResponse("/login?signed-in", 303)
        response.set_cookie(
            self.settings.cookie_name,
            self.sessions.create(self.settings.username),
            httponly=True,
            secure=self.settings.secure_cookies,
            samesite="strict",
            path="/",
        )
        return response

    async def logout(self, visit: Visit) -> Response:
        self.sessions.end(visit.request.cookies.get(self.settings.cookie_name, ""))
        visit.audit("sign_out", "-", "ok")
        response = RedirectResponse("/login", 303)
        response.delete_cookie(
            self.settings.cookie_name,
            path="/",
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="strict",
        )
        return response

    # -- Vault page --

    async def vault_page(self, visit: Visit) -> Response:
        snapshot, payload = await self.load()
        saved = snapshot.payload is not None
        return visit.page(
            "Vault",
            h(
                "div",
                h("h1", "Vault"),
                h(
                    "p",
                    "Every account is stored in one encrypted file. MCP services receive accounts over an encrypted connection and keep them only in memory.",
                    class_="lead",
                ),
                class_="heading",
            ),
            h(
                "dl",
                h("div", h("dt", "Encryption"), h("dd", "AES-256-GCM")),
                h(
                    "div",
                    h("dt", "Revision"),
                    h("dd", payload.get("revision", "Nothing saved yet")),
                ),
                h(
                    "div",
                    h("dt", "Last change"),
                    h("dd", ago(payload.get("updated_at")).capitalize() if saved else "None"),
                ),
                class_="facts",
            ),
            h(
                "section",
                h("h2", "Back up"),
                h(
                    "p",
                    "The backup is encrypted and useless without the vault key. Store the key separately, such as in a password manager. A lost key cannot be recovered.",
                ),
                h(
                    "a",
                    icon("download"),
                    "Download encrypted backup",
                    href="/backup",
                    class_="button primary",
                )
                if saved
                else h(
                    "p", "Add an account first; there is nothing to back up yet.", class_="muted"
                ),
                class_="panel prose",
            ),
            h(
                "section",
                h("h2", "Restore"),
                h(
                    "p",
                    "Stop this service, copy the backup into its data directory as ",
                    h("code", "vault.enc"),
                    ", then start it with the same vault key.",
                ),
                class_="panel prose",
            ),
            current="/vault",
        )

    async def backup(self, visit: Visit) -> Response:
        snapshot, payload = await self.load()
        if snapshot.payload is None:
            raise HTTPException(404)
        visit.audit("backup", "vault", "ok", payload.get("revision"))
        name = f"{SERVICE}-vault-{datetime.now(UTC):%Y%m%d}-r{payload.get('revision', 0)}.enc"
        return Response(
            snapshot.encrypted,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{name}"'},
        )

    async def static(self, request: Request) -> Response:
        name = request.path_params["name"]
        if name == "favicon.svg":
            return Response(icon("favicon"), media_type="image/svg+xml")
        if name not in STATIC_TYPES:
            raise HTTPException(404)
        return Response((STATIC_DIRECTORY / name).read_bytes(), media_type=STATIC_TYPES[name])


COOKIE_LOST = notice(
    "error",
    "Your browser did not keep the sign-in",
    f"Open this page over HTTPS. To allow plain HTTP, set {ENV_PREFIX}_ADMIN_INSECURE_HTTP_COOKIES=true on this service.",
)


def conflict_notice() -> Markup:
    return notice(
        "warning",
        "The accounts changed while this page was open",
        "Review the current values, enter any secrets again, then save.",
    )


def create_app(settings: AdminSettings, vault: Vault, redactor: Redactor):
    from src.admin.accounts import account_routes

    ui = AdminUI(settings, vault, redactor)
    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            pull_route(vault, settings.shared_secret),
            Route("/login", ui.login, methods=["GET", "POST"]),
            Route("/logout", ui.view(ui.logout), methods=["POST"]),
            Route("/vault", ui.view(ui.vault_page), methods=["GET"]),
            Route("/backup", ui.view(ui.backup), methods=["GET"]),
            Route("/static/{name}", ui.static, methods=["GET"]),
            *account_routes(ui),
        ],
        exception_handlers={HTTPException: ui.show_error, Exception: ui.show_failure},
    )
    app.state.ui = ui
    return Guard(app, settings)
