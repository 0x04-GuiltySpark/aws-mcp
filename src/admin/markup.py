"""HTML construction that escapes text and attributes unless they are already markup."""

from html import escape

VOID_ELEMENTS = {"br", "input", "link", "meta"}


class Markup(str):
    """Text that is already safe HTML. Create it only from h() or constant strings."""


def render(child) -> str:
    if child is None or child is False:
        return ""
    if isinstance(child, Markup):
        return child
    if isinstance(child, list | tuple):
        return "".join(render(item) for item in child)
    return escape(str(child))


def h(tag: str, *children, **attributes) -> Markup:
    """Build an element. Underscores in attribute names become hyphens; a trailing one is dropped."""
    parts = [f"<{tag}"]
    for name, value in attributes.items():
        if value is None or value is False:
            continue
        name = name.rstrip("_").replace("_", "-")
        parts.append(f" {name}" if value is True else f' {name}="{escape(str(value))}"')
    parts.append(">")
    if tag not in VOID_ELEMENTS:
        parts.append(render(children))
        parts.append(f"</{tag}>")
    return Markup("".join(parts))


def join(*children) -> Markup:
    return Markup(render(children))
