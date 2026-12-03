"""Markdown links whose URL runs JavaScript when a support agent clicks them.

Customer messages are rendered from a small Markdown subset in the support
console. The renderer HTML-escaped everything correctly, so ``<script>``
tags were harmless, but it copied a link's URL into ``href`` without
checking its scheme. ``[View invoice](javascript:...)`` became a normal-
looking link that ran the attacker's script with the agent's session.

The fix decides what a URL's scheme is the way a browser does (ignoring
leading control characters and spaces and any tab or newline), allows only
http, https, mailto and relative URLs, and renders anything else as a dead
link.
"""
from __future__ import annotations

import html
import re
from typing import Callable

# [text](url) on one line. The URL may contain tabs, because browsers
# delete tabs inside URLs and attackers use that to split "java\tscript:".
LINK_PATTERN = re.compile(r"\[([^\]\n]*)\]\(([^)\n]*)\)")
ALLOWED_SCHEMES = {"http", "https", "mailto"}
BLOCKED_HREF = "#"
# The WHATWG URL parser strips leading/trailing C0 controls and spaces,
# and removes every ASCII tab and newline before parsing.
URL_STRIP_CHARACTERS = "".join(chr(code) for code in range(0x21))
URL_REMOVED_CHARACTERS = ("\t", "\n", "\r")
# A scheme is a letter followed by letters, digits, "+", "-" or ".", then ":".
SCHEME_PATTERN = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*):")


def render_markdown(text: str, href_for: Callable[[str], str]) -> str:
    """Render links, HTML-escape everything else. ``href_for`` vets each URL."""
    parts = []
    position = 0
    for match in LINK_PATTERN.finditer(text):
        parts.append(html.escape(text[position:match.start()]))
        label = html.escape(match.group(1))
        href = html.escape(href_for(match.group(2)), quote=True)
        parts.append(f'<a href="{href}" rel="nofollow noopener noreferrer">{label}</a>')
        position = match.end()
    parts.append(html.escape(text[position:]))
    return "".join(parts)


# --- Original renderer ------------------------------------------------------

def naive_href(url: str) -> str:
    """Original code: any URL goes into href as-is (escaping happens later)."""
    return url


def naive_render(text: str) -> str:
    return render_markdown(text, naive_href)


# --- Fixed renderer ----------------------------------------------------------

def browser_view_of_url(url: str) -> str:
    """The string a browser actually parses for this href value."""
    cleaned = url.strip(URL_STRIP_CHARACTERS)
    for character in URL_REMOVED_CHARACTERS:
        cleaned = cleaned.replace(character, "")
    return cleaned


def url_scheme(url: str) -> str | None:
    """Lower-case scheme of the URL, or None for a relative URL."""
    match = SCHEME_PATTERN.match(url)
    if match is None:
        # No scheme at the start ("/help", "#top", "page?a=b:c"): relative.
        return None
    return match.group(1).lower()


def safe_href(url: str) -> str:
    """Return the URL if its scheme is allowed, else a harmless placeholder."""
    cleaned = browser_view_of_url(url)
    scheme = url_scheme(cleaned)
    if scheme is not None and scheme not in ALLOWED_SCHEMES:
        return BLOCKED_HREF
    # Return the cleaned form, so the browser sees exactly what we checked.
    return cleaned


def safe_render(text: str) -> str:
    return render_markdown(text, safe_href)
