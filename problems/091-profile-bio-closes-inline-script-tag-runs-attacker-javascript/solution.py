"""User data embedded as JSON in an inline <script> breaks out and runs attacker code.

The profile page hands its data to the front-end by writing
``<script>window.__PROFILE__ = {json.dumps(profile)};</script>``. ``json.dumps``
produces valid JSON, but it does not escape ``<``, so a bio containing
``</script><script>...`` ends the script element early: the browser's HTML
parser looks for ``</script`` before any JavaScript parser sees the text.

The fix escapes ``<``, ``>``, ``&`` and the line separators U+2028/U+2029 as
JSON ``\\uXXXX`` sequences. The result is still JSON that parses back to the
exact same data, but it can never contain ``</script`` or ``<!--``.
"""
from __future__ import annotations

import html
import json
from html.parser import HTMLParser
from typing import Any

PAGE_TEMPLATE = (
    "<!doctype html><html><head><title>Profile</title></head><body>"
    '<div id="app"></div>'
    "<script>window.__PROFILE__ = {data};</script>"
    '<script src="/static/app.js"></script>'
    "</body></html>"
)

# Characters that mean something to the HTML parser inside <script>, plus the
# two line separators that pre-ES2019 JavaScript treats as line breaks inside
# string literals (a SyntaxError on old browsers).
SCRIPT_UNSAFE_CHARACTERS = {
    "<": "\\u003c",
    ">": "\\u003e",
    "&": "\\u0026",
    " ": "\\u2028",
    " ": "\\u2029",
}


def naive_profile_json(profile: dict[str, Any]) -> str:
    """The original code: plain json.dumps, which leaves ``</script>`` intact."""
    return json.dumps(profile)


def html_escaped_profile_json(profile: dict[str, Any]) -> str:
    """A tempting wrong fix: HTML-escaping, as you would for an HTML body.

    Script content is raw text: the browser does not decode ``&lt;`` there,
    so the front-end receives the escaped text and shows ``&lt;3`` to users.
    """
    return html.escape(json.dumps(profile))


def script_safe_json(value: Any) -> str:
    """JSON that is safe to place directly inside a <script> element."""
    # ensure_ascii=False keeps non-ASCII text readable; U+2028/U+2029 are
    # handled by the replacement table below either way.
    text = json.dumps(value, ensure_ascii=False)
    escaped_parts = []
    for character in text:
        escaped_parts.append(SCRIPT_UNSAFE_CHARACTERS.get(character, character))
    return "".join(escaped_parts)


def render_profile_page(profile: dict[str, Any], serialise=script_safe_json) -> str:
    """Render the page with the profile embedded as a JavaScript object literal."""
    return PAGE_TEMPLATE.format(data=serialise(profile))


def naive_render_profile_page(profile: dict[str, Any]) -> str:
    """The original page, for side-by-side comparison."""
    return render_profile_page(profile, serialise=naive_profile_json)


class ScriptCollector(HTMLParser):
    """Collects the script elements the way a browser's HTML parser splits them.

    Python's HTMLParser treats <script> content as raw text that ends at the
    first ``</script``, which is the same rule browsers follow.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.scripts: list[dict[str, Any]] = []
        self._inside_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "script":
            self._inside_script = True
            self.scripts.append({"attrs": dict(attrs), "text": ""})

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._inside_script = False

    def handle_data(self, data: str) -> None:
        if self._inside_script:
            self.scripts[-1]["text"] += data


def parse_scripts(page: str) -> list[dict[str, Any]]:
    """Return every script element in the page, with attributes and text."""
    collector = ScriptCollector()
    collector.feed(page)
    collector.close()
    return collector.scripts


def embedded_profile(page: str) -> Any:
    """Read the profile back out of the first script, as the front-end would."""
    prefix = "window.__PROFILE__ = "
    script_text = parse_scripts(page)[0]["text"]
    if not script_text.startswith(prefix) or not script_text.endswith(";"):
        raise ValueError("first script is not the profile assignment")
    # A JSON value is a valid JavaScript expression, so json.loads reads
    # exactly what the browser's JavaScript engine would evaluate.
    return json.loads(script_text[len(prefix):-1])
