"""Inline icons drawn on a 24 unit grid."""

from math import cos, pi, sin

from src.admin.branding import MARK, MARK_COLOUR
from src.admin.markup import Markup

PATHS = {
    "mark": MARK,
    "check": '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
    "alert": '<path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5"/><path d="M12 17.2v.1"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.7v.1"/>',
    "copy": '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5v-2a2 2 0 0 0-2-2h-7a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h2"/>',
    "back": '<path d="M19 12H5"/><path d="m11 6-6 6 6 6"/>',
    "plus": '<path d="M12 5v14"/><path d="M5 12h14"/>',
    "key": '<circle cx="8" cy="15.5" r="4"/><path d="m11 12.5 8-8"/><path d="m16 7.5 2.5 2.5"/>',
    "certificate": '<path d="M13.5 17H5.5a2 2 0 0 1-2-2V6.500a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2V10"/><path d="M7.500 8.500h9"/><path d="M7.500 12h4"/><circle cx="17" cy="14.500" r="2.700"/><path d="m15.500 17-.7 4 2.200-1.200 2.200 1.200-.7-4"/>',
    "download": '<path d="M12 4v11"/><path d="m7 10.500 5 5 5-5"/><path d="M5 19.500h14"/>',
    "upload": '<path d="M12 16V5"/><path d="m7 9.500 5-5 5 5"/><path d="M5 19.500h14"/>',
}


def _dial() -> str:
    ticks = []
    for index in range(60):
        angle = index * pi / 30
        inner = 82 if index % 5 else 76
        ticks.append(
            f'<path d="M{100 + inner * sin(angle):.1f} {100 - inner * cos(angle):.1f}'
            f'L{100 + 90 * sin(angle):.1f} {100 - 90 * cos(angle):.1f}"/>'
        )
    spokes = [
        f'<path d="M{100 + 18 * sin(a):.1f} {100 - 18 * cos(a):.1f}L{100 + 48 * sin(a):.1f} {100 - 48 * cos(a):.1f}"/>'
        f'<circle cx="{100 + 54 * sin(a):.1f}" cy="{100 - 54 * cos(a):.1f}" r="6"/>'
        for a in (0.35, 0.35 + 2 * pi / 3, 0.35 + 4 * pi / 3)
    ]
    return (
        '<circle cx="100" cy="100" r="98"/>'
        + "".join(ticks)
        + '<circle cx="100" cy="100" r="68"/><circle cx="100" cy="100" r="18"/>'
        + "".join(spokes)
    )


DIAL = _dial()


def icon(name: str, class_: str = "icon") -> Markup:
    if name == "favicon":
        return Markup(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            f'<rect width="32" height="32" rx="7" fill="{MARK_COLOUR}"/>'
            '<g transform="translate(4 4)" fill="none" stroke="#fff" stroke-width="1.8" '
            f'stroke-linecap="round" stroke-linejoin="round">{MARK}</g></svg>'
        )
    box, body = ("0 0 200 200", DIAL) if name == "dial" else ("0 0 24 24", PATHS[name])
    return Markup(
        f'<svg class="{class_}" viewBox="{box}" aria-hidden="true" focusable="false">{body}</svg>'
    )
