"""AWS account screens: source access keys and the roles they can assume."""

import json

import botocore.session
from botocore.exceptions import BotoCoreError, ClientError
from starlette.exceptions import HTTPException
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from src import sessions
from src.admin.icons import icon
from src.admin.markup import Markup, h, join
from src.admin.ui import (
    AdminUI,
    CheckFailed,
    Form,
    Visit,
    ago,
    copyable,
    identifier,
    link,
    now_iso,
)
from src.configuration import PROFILE_TYPE, SOURCE_TYPE, ServiceError, Settings, parse_payload
from src.errors import aws_failure
from src.security import Redactor

DEFAULT_REGION = "us-east-1"
TEST_SETTINGS = Settings(request_timeout=15)
SOURCE_LABELS = {
    "name": "Name",
    "aws_access_key_id": "Access key ID",
    "aws_secret_access_key": "Secret access key",
}
PROFILE_LABELS = {
    "name": "Name",
    "source": "Access key",
    "role_arn": "Role ARN",
    "region": "Default region",
    "duration_seconds": "Session length",
    "role_session_name": "Session name",
}
TEST_FAILURES = {
    "InvalidClientTokenId": "AWS does not recognise this access key ID. A new key can take a few seconds to become active.",
    "SignatureDoesNotMatch": "The secret access key does not match this access key ID.",
    "AccessDenied": "AWS refused to assume the role. Check that the role trusts this IAM user and that the user's policy allows sts:AssumeRole on the role.",
    "ValidationError": "AWS rejected the role settings. The session length may be longer than the role allows.",
    "ExpiredToken": "AWS reports that this access key has expired.",
}


def masked(key_id: str) -> str:
    return f"{key_id[:4]}••••{key_id[-4:]}"


def explain(action):
    """Run a live AWS test and convert failures into safe, useful messages."""
    try:
        return action()
    except ServiceError as error:
        raise CheckFailed(str(error)) from None
    except ClientError as error:
        failure = aws_failure(error)
        if failure["code"] == "RATE_LIMITED":
            raise CheckFailed(failure["message"]) from None
        code = error.response.get("Error", {}).get("Code", "")
        raise CheckFailed(
            TEST_FAILURES.get(code)
            or f"AWS returned {code if code.isalnum() else 'an unexpected error'}."
        ) from None
    except BotoCoreError:
        raise CheckFailed(
            "AWS could not be reached. Check outbound HTTPS access and the region."
        ) from None


class Candidate:
    """Supplies one unsaved profile to the normal session code."""

    def __init__(self, profile):
        self.profile = profile

    def select(self, name):
        return self.profile


def verify_profile(profile) -> str:
    """Assume the role and check the resulting identity exactly as the MCP service does."""

    def action():
        redactor = Redactor()
        manager = sessions.Sessions(TEST_SETTINGS, Candidate(profile), redactor)
        opened = manager.open(profile.name)
        manager.close(opened["session_id"])
        return opened["arn"]

    return explain(action)


def verify_source(source: dict, region: str) -> str:
    return explain(lambda: sessions.source_identity(source, region, TEST_SETTINGS))


def supported(entries: dict, type_name: str) -> dict:
    return {name: entry for name, entry in entries.items() if entry["type"] == type_name}


def profiles_using(payload: dict, source: str) -> dict:
    return {
        name: entry
        for name, entry in sorted(payload["profiles"].items())
        if entry.get("source") == source
    }


def source_region(payload: dict, source: str) -> str:
    regions = [
        entry["region"]
        for entry in supported(profiles_using(payload, source), PROFILE_TYPE).values()
    ]
    return regions[0] if regions else DEFAULT_REGION


class Accounts:
    def __init__(self, ui: AdminUI):
        self.ui = ui

    def source_mark(self, entry: dict) -> str:
        return self.ui.fingerprint(entry["aws_access_key_id"], entry["aws_secret_access_key"])

    def profile_mark(self, payload: dict, entry: dict) -> str:
        fields = {key: value for key, value in entry.items() if key != "updated_at"}
        return self.ui.fingerprint(fields, self.source_mark(payload["sources"][entry["source"]]))

    # -- Overview --

    async def overview(self, visit: Visit) -> Response:
        snapshot, payload = await self.ui.load()
        sources, profiles = payload["sources"], payload["profiles"]
        if not sources:
            return visit.page("Accounts", self.welcome(), current="/")
        count, keys = len(profiles), len(sources)
        summary = (
            f"{count} profile{'' if count == 1 else 's'} using "
            f"{keys} access key{'' if keys == 1 else 's'}"
        )
        return visit.page(
            "Accounts",
            h(
                "div",
                h("div", h("h1", "Accounts"), h("p", summary, class_="lead")),
                h(
                    "a",
                    icon("plus"),
                    "Add access key",
                    href="/sources/new",
                    class_="button primary",
                ),
                class_="heading split",
            ),
            [self.source_panel(visit, payload, name) for name in sorted(sources)],
            current="/",
        )

    def welcome(self) -> Markup:
        steps = (
            ("Create an IAM user", "Give it no permissions except assuming the roles you choose."),
            ("Add its access key here", "The key is tested, encrypted and never shown again."),
            ("Add a profile for each role", "Profiles appear to MCP clients straight away."),
        )
        return h(
            "section",
            h("h1", "Connect your first AWS account"),
            h(
                "p",
                "One access key can open any number of roles, across any number of accounts.",
                class_="lead",
            ),
            h("ol", *(h("li", h("strong", title), h("span", text)) for title, text in steps)),
            h("a", icon("plus"), "Add access key", href="/sources/new", class_="button primary"),
            class_="welcome",
        )

    def source_panel(self, visit: Visit, payload: dict, name: str) -> Markup:
        entry = payload["sources"][name]
        used = profiles_using(payload, name)
        if entry["type"] != SOURCE_TYPE:
            return h(
                "section",
                h("header", h("div", h("h2", name), h("p", "Managed by a newer version"))),
                class_="credential",
            )
        return h(
            "section",
            h(
                "header",
                icon("key"),
                h(
                    "div",
                    h("h2", name),
                    h(
                        "p",
                        h("code", masked(entry["aws_access_key_id"])),
                        h("span", f"Saved {ago(entry['updated_at'])}")
                        if entry.get("updated_at")
                        else None,
                        self.ui.check_badge(("source", name), self.source_mark(entry)),
                        class_="meta",
                    ),
                ),
                h(
                    "div",
                    visit.post_button(link("/sources/test", name=name), "Test", busy="Testing…"),
                    h(
                        "a",
                        "Replace key",
                        href=link("/sources/replace", name=name),
                        class_="button secondary",
                    ),
                    h(
                        "a",
                        "Delete",
                        href=link("/sources/delete", name=name),
                        class_="button quiet",
                    )
                    if not used
                    else None,
                    class_="tools",
                ),
            ),
            self.profile_table(visit, payload, used)
            if used
            else h(
                "p", "No profiles use this key yet, so MCP clients cannot use it.", class_="none"
            ),
            h(
                "footer",
                h("a", icon("plus"), "Add profile", href=link("/profiles/new", source=name)),
            ),
            class_="credential",
            aria_label=f"Access key {name}",
        )

    def profile_table(self, visit: Visit, payload: dict, entries: dict) -> Markup:
        rows = []
        for name, entry in entries.items():
            if entry["type"] != PROFILE_TYPE:
                rows.append(
                    h("tr", h("th", name, scope="row"), h("td", "Newer version", colspan="4"))
                )
                continue
            account, role = entry["role_arn"].split(":", 5)[4:]
            rows.append(
                h(
                    "tr",
                    h("th", name, scope="row"),
                    h("td", h("code", account), data_label="Account"),
                    h("td", role.removeprefix("role/"), data_label="Role", class_="wrap"),
                    h("td", entry["region"], data_label="Region"),
                    h(
                        "td",
                        self.ui.check_badge(("profile", name), self.profile_mark(payload, entry)),
                        data_label="Status",
                    ),
                    h(
                        "td",
                        h(
                            "div",
                            visit.post_button(
                                link("/profiles/test", name=name),
                                join("Test", h("span", f" {name}", class_="hidden")),
                                style="quiet",
                                busy="Testing…",
                            ),
                            h(
                                "a",
                                "Edit",
                                h("span", f" {name}", class_="hidden"),
                                href=link("/profiles/edit", name=name),
                                class_="button quiet",
                            ),
                            h(
                                "a",
                                "Delete",
                                h("span", f" {name}", class_="hidden"),
                                href=link("/profiles/delete", name=name),
                                class_="button quiet",
                            ),
                            class_="tools",
                        ),
                    ),
                )
            )
        headings = ("Profile", "Account", "Role", "Region", "Status")
        return h(
            "table",
            h(
                "thead",
                h(
                    "tr",
                    *(h("th", text, scope="col") for text in headings),
                    h("th", h("span", "Actions", class_="hidden"), scope="col"),
                ),
            ),
            h("tbody", *rows),
        )

    # -- Access keys --

    def find(self, payload: dict, section: str, name: str, type_name: str) -> dict:
        entry = payload[section].get(name)
        if entry is None or entry["type"] != type_name:
            raise HTTPException(404)
        return entry

    def source_guide(self) -> Markup:
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Resource": ["arn:aws:iam::111111111111:role/ReadOnlyAudit"],
                }
            ],
        }
        return join(
            h("h2", "What this key needs"),
            h(
                "p",
                "Use an IAM user created only for this service. Its policy should allow it to assume your chosen roles and nothing else.",
            ),
            copyable(json.dumps(policy, indent=2)),
            h("p", "Temporary keys that start with ASIA cannot be used."),
        )

    async def source_form(self, visit: Visit) -> Response:
        replacing = visit.request.url.path == "/sources/replace"
        snapshot, payload = await self.ui.load()
        name = visit.name if replacing else visit.value("name")
        if replacing:
            self.find(payload, "sources", name, SOURCE_TYPE)

        def show(form: Form, digest: str, status: int = 200) -> Response:
            used = len(profiles_using(payload, name)) if replacing else 0
            return visit.form_page(
                f"Replace key for {name}" if replacing else "Add access key",
                f"{used} profile{'' if used == 1 else 's'} will use the new key as soon as it is saved. Deactivate the old key in AWS afterwards."
                if replacing
                else "This long-term key belongs to the IAM user that assumes your roles.",
                form,
                None
                if replacing
                else form.control(
                    "name",
                    "Name",
                    hint="A label for you, such as audit-user.",
                    maxlength="80",
                    autofocus=True,
                ),
                form.control(
                    "aws_access_key_id",
                    "Access key ID",
                    placeholder="AKIA…",
                    maxlength="128",
                    autofocus=replacing,
                    class_="mono",
                ),
                form.control(
                    "aws_secret_access_key",
                    "Secret access key",
                    hint="Encrypted when saved. It is never shown again.",
                    secret=True,
                    type="password",
                    maxlength="256",
                    autocomplete="off",
                    class_="mono",
                ),
                digest=digest,
                aside=self.source_guide(),
                status=status,
            )

        if visit.form is None:
            return show(Form(), snapshot.digest)
        form = Form({key: visit.value(key) for key in ("name", "aws_access_key_id")})
        if not replacing and name in payload["sources"]:
            form.errors["name"] = "Another access key already uses this name."
            return show(form, visit.value("digest"), 422)

        def change(target: dict) -> None:
            target["sources"][name] = {
                "type": SOURCE_TYPE,
                "aws_access_key_id": visit.value("aws_access_key_id"),
                "aws_secret_access_key": visit.value("aws_secret_access_key"),
                "updated_at": now_iso(),
            }

        def test(target: dict, profiles: dict) -> str:
            arn = verify_source(target["sources"][name], source_region(target, name))
            return f"This key belongs to {arn}."

        def tested(target: dict, detail: str) -> None:
            mark = self.source_mark(target["sources"][name])
            self.ui.record(("source", name), mark, True, detail)

        return await visit.submit(
            form,
            show,
            change,
            action="replace_key" if replacing else "add_key",
            item=name if replacing else "new",
            saved_item=name,
            saved=f"{name} was updated" if replacing else f"{name} was added",
            labels=SOURCE_LABELS,
            test=test,
            tested=tested,
        )

    async def source_test(self, visit: Visit) -> Response:
        payload = (await self.ui.load())[1]
        entry = self.find(payload, "sources", visit.name, SOURCE_TYPE)
        region = source_region(payload, visit.name)
        return await self.test(
            visit,
            ("source", visit.name),
            self.source_mark(entry),
            lambda: f"This key belongs to {verify_source(entry, region)}.",
        )

    # -- Profiles --

    def profile_guide(self, payload: dict, source: str) -> Markup:
        entry = payload["sources"].get(source, {})
        check = self.ui.checks.get(("source", source))
        principal = "arn:aws:iam::<account>:user/<iam-user>"
        if (
            check
            and check.passed
            and entry.get("type") == SOURCE_TYPE
            and check.fingerprint == self.source_mark(entry)
        ):
            principal = check.message.removeprefix("This key belongs to ").removesuffix(".")
        trust = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": principal},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
        return join(
            h("h2", "Role trust policy"),
            h("p", "The role must trust the IAM user that owns the access key."),
            copyable(json.dumps(trust, indent=2)),
            h(
                "p",
                "The role's own permissions decide what MCP clients can do, so prefer read-only policies.",
            ),
        )

    async def profile_form(self, visit: Visit) -> Response:
        editing = visit.request.url.path == "/profiles/edit"
        snapshot, payload = await self.ui.load()
        sources = sorted(supported(payload["sources"], SOURCE_TYPE))
        if not sources:
            return RedirectResponse("/sources/new", 303)
        name = visit.name if editing else visit.value("name")
        current = self.find(payload, "profiles", name, PROFILE_TYPE) if editing else {}

        def show(form: Form, digest: str, status: int = 200) -> Response:
            advanced = ("duration_seconds", "role_session_name")
            return visit.form_page(
                f"Edit {name}" if editing else "Add profile",
                "MCP clients see the change the next time they list or open a profile. Sessions already open are unaffected."
                if editing
                else "A profile gives MCP clients one role in one AWS account.",
                form,
                None
                if editing
                else form.control(
                    "name",
                    "Name",
                    hint="MCP clients choose accounts by this name, such as production-ro.",
                    maxlength="80",
                    autofocus=True,
                ),
                form.control(
                    "source", "Access key", options=[(source, source) for source in sources]
                ),
                form.control(
                    "role_arn",
                    "Role ARN",
                    placeholder="arn:aws:iam::111111111111:role/ReadOnlyAudit",
                    class_="mono",
                ),
                form.control(
                    "region",
                    "Default region",
                    hint="Used when a request does not name a region.",
                    placeholder="eu-west-1",
                    list="regions",
                ),
                h(
                    "datalist",
                    *(
                        h("option", value=region)
                        for region in botocore.session.Session().get_available_regions("ec2")
                    ),
                    id="regions",
                ),
                h(
                    "details",
                    h("summary", "Session options"),
                    form.control(
                        "duration_seconds",
                        "Session length",
                        hint="Seconds, from 900 to 43200. AWS uses 3600 if this is empty.",
                        optional=True,
                        inputmode="numeric",
                    ),
                    form.control(
                        "role_session_name",
                        "Session name",
                        hint="Appears in CloudTrail so you can recognise this service.",
                        optional=True,
                    ),
                    open=any(form.values.get(key) or form.errors.get(key) for key in advanced),
                ),
                digest=digest,
                aside=self.profile_guide(payload, form.values.get("source") or sources[0]),
                status=status,
            )

        if visit.form is None:
            values = {key: str(value) for key, value in current.items()}
            if not editing:
                values["source"] = visit.request.query_params.get("source", "")
            return show(Form(values), snapshot.digest)
        form = Form({key: visit.value(key) for key in PROFILE_LABELS})
        if not editing and name in payload["profiles"]:
            form.errors["name"] = "Another profile already uses this name."
            return show(form, visit.value("digest"), 422)

        def change(target: dict) -> None:
            entry = {
                "type": PROFILE_TYPE,
                "source": visit.value("source"),
                "role_arn": visit.value("role_arn"),
                "region": visit.value("region").lower(),
                "updated_at": now_iso(),
            }
            duration = visit.value("duration_seconds")
            if duration:
                valid = duration.isascii() and duration.isdigit() and len(duration) <= 6
                entry["duration_seconds"] = int(duration) if valid else duration
            if visit.value("role_session_name"):
                entry["role_session_name"] = visit.value("role_session_name")
            target["profiles"][name] = entry

        def tested(target: dict, detail: str) -> None:
            mark = self.profile_mark(target, target["profiles"][name])
            self.ui.record(("profile", name), mark, True, detail)

        return await visit.submit(
            form,
            show,
            change,
            action="edit_profile" if editing else "add_profile",
            item=name if editing else "new",
            saved_item=name,
            saved=f"{name} was updated" if editing else f"{name} is ready to use",
            labels=PROFILE_LABELS,
            test=lambda target, profiles: f"Signed in as {verify_profile(profiles[name])}.",
            tested=tested,
        )

    async def profile_test(self, visit: Visit) -> Response:
        payload = (await self.ui.load())[1]
        entry = self.find(payload, "profiles", visit.name, PROFILE_TYPE)
        profile = parse_payload(payload, self.ui.redactor)[visit.name]
        return await self.test(
            visit,
            ("profile", visit.name),
            self.profile_mark(payload, entry),
            lambda: f"Signed in as {verify_profile(profile)}.",
        )

    # -- Shared actions --

    async def test(self, visit: Visit, key: tuple[str, str], mark: str, action) -> Response:
        try:
            message = await self.ui.run_test(action)
        except CheckFailed as error:
            self.ui.record(key, mark, False, str(error))
            visit.notify("error", f"{visit.name} failed its test", str(error))
            visit.audit(f"test_{key[0]}", visit.name, "failed")
        else:
            self.ui.record(key, mark, True, message)
            visit.notify("success", f"{visit.name} is working", message)
            visit.audit(f"test_{key[0]}", visit.name, "ok")
        return RedirectResponse("/", 303)

    async def delete(self, visit: Visit) -> Response:
        source = visit.request.url.path == "/sources/delete"
        section, type_name = ("sources", SOURCE_TYPE) if source else ("profiles", PROFILE_TYPE)
        snapshot, payload = await self.ui.load()
        entry = self.find(payload, section, visit.name, type_name)
        if source and profiles_using(payload, visit.name):
            visit.notify("error", f"{visit.name} is still in use", "Delete its profiles first.")
            return RedirectResponse("/", 303)

        def show(form: Form, digest: str, status: int = 200) -> Response:
            return visit.form_page(
                f"Delete {visit.name}?",
                "The access key is removed from this service. Deactivate it in AWS as well if nothing else uses it."
                if source
                else "MCP clients can no longer open this profile. Sessions already open continue until they end.",
                form,
                h(
                    "div",
                    identifier(masked(entry["aws_access_key_id"]), "Access key ID")
                    if source
                    else identifier(entry["role_arn"], "Role"),
                    class_="subject",
                ),
                digest=digest,
                submit="Delete access key" if source else "Delete profile",
                untested=None,
                busy="Deleting…",
                danger=True,
                status=status,
            )

        if visit.form is None:
            return show(Form(), snapshot.digest)
        return await visit.submit(
            Form(),
            show,
            lambda target: target[section].pop(visit.name, None),
            action="delete_key" if source else "delete_profile",
            item=visit.name,
            saved=f"{visit.name} was deleted",
            labels={},
        )


def account_routes(ui: AdminUI) -> list[Route]:
    accounts = Accounts(ui)
    both = ["GET", "POST"]
    return [
        Route("/", ui.view(accounts.overview), methods=["GET"]),
        Route("/sources/new", ui.view(accounts.source_form), methods=both),
        Route("/sources/replace", ui.view(accounts.source_form), methods=both),
        Route("/sources/delete", ui.view(accounts.delete), methods=both),
        Route("/sources/test", ui.view(accounts.source_test), methods=["POST"]),
        Route("/profiles/new", ui.view(accounts.profile_form), methods=both),
        Route("/profiles/edit", ui.view(accounts.profile_form), methods=both),
        Route("/profiles/delete", ui.view(accounts.delete), methods=both),
        Route("/profiles/test", ui.view(accounts.profile_test), methods=["POST"]),
    ]
