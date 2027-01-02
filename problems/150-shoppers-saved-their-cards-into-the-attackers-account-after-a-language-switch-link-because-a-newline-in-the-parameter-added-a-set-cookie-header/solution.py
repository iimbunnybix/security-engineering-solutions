"""Stop CR/LF in request parameters from writing new HTTP response headers.

The shop's language switcher (/lang?to=fr&next=/cart) answered with
``Set-Cookie: lang=<to>`` and ``Location: <next>``, built by pasting the
decoded parameters into the raw response. A link whose parameter contained
"%0D%0A" ended the header line early, so the attacker could add his own
``Set-Cookie: session=...`` (logging the victim into the attacker's account)
or end the headers and write a fake page body (HTTP response splitting).

The fix puts one validating serializer in front of every response (it refuses
CR, LF, NUL and other control characters in header names and values), keeps
the language to an allowlist, and percent-encodes the redirect target.
"""
from __future__ import annotations

import re
from urllib.parse import quote

CRLF = "\r\n"
SUPPORTED_LANGUAGES = frozenset(["en", "fr", "de", "es"])
DEFAULT_LANGUAGE = "en"
DEFAULT_REDIRECT = "/"
# RFC 9110 "token" characters: the only ones allowed in a header name.
HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Characters kept as-is in the Location path; everything else (spaces,
# CR, LF, quotes, non-ASCII) is percent-encoded.
LOCATION_SAFE_CHARACTERS = "/?=&#%:@!$'()*+,;~-._"
HORIZONTAL_TAB = "\t"

Headers = list[tuple[str, str]]


class HeaderInjectionError(ValueError):
    """A header name or value would change the structure of the response."""


# --- the original, vulnerable handler ------------------------------------------
def naive_serialize(status: str, headers: Headers, body: str) -> str:
    """Original response writer: joins header lines with no checks at all."""
    lines = [f"HTTP/1.1 {status}"]
    for name, value in headers:
        lines.append(f"{name}: {value}")
    return CRLF.join(lines) + CRLF + CRLF + body


def naive_language_switch(language: str, next_url: str) -> str:
    """Original /lang handler: decoded parameters go straight into headers."""
    headers = [("Location", next_url),
               ("Set-Cookie", f"lang={language}; Path=/"),
               ("Content-Length", "0")]
    return naive_serialize("302 Found", headers, "")


# --- what a client or cache sees -----------------------------------------------
def parse_response(raw: str) -> tuple[Headers, str]:
    """Split raw response text the way a browser or shared cache does."""
    head, _, body = raw.partition(CRLF + CRLF)
    headers = []
    for line in head.split(CRLF)[1:]:
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return headers, body


def header_values(headers: Headers, name: str) -> list[str]:
    """All values of one header, case-insensitively."""
    return [value for key, value in headers if key.lower() == name.lower()]


# --- the fix -------------------------------------------------------------------
def validate_header(name: str, value: str) -> None:
    """Refuse any header that could end its line or smuggle control bytes."""
    if not HEADER_NAME_PATTERN.match(name):
        raise HeaderInjectionError(f"invalid header name {name!r}")
    for character in value:
        # Tab is legal inside a field value; every other control character,
        # above all CR and LF, is not, and DEL is excluded too.
        if character == HORIZONTAL_TAB:
            continue
        if ord(character) < 0x20 or ord(character) == 0x7F:
            raise HeaderInjectionError(f"control character {character!r} in {name}")


def safe_serialize(status: str, headers: Headers, body: str) -> str:
    """Response writer used for every response: validates before writing."""
    for name, value in headers:
        validate_header(name, value)
    return naive_serialize(status, headers, body)


def safe_language(language: str) -> str:
    """Only a supported language code may reach the cookie."""
    if language in SUPPORTED_LANGUAGES:
        return language
    return DEFAULT_LANGUAGE


def safe_redirect_target(next_url: str) -> str:
    """Local path only, percent-encoded so no byte can break the header."""
    # A single leading slash keeps the redirect on this site; "//host" and
    # "/\\host" are read by browsers as another site (see problem 011).
    if not next_url.startswith("/") or next_url[1:2] in ("/", "\\"):
        return DEFAULT_REDIRECT
    return quote(next_url, safe=LOCATION_SAFE_CHARACTERS)


def language_switch(language: str, next_url: str) -> str:
    """Fixed /lang handler."""
    headers = [("Location", safe_redirect_target(next_url)),
               ("Set-Cookie", f"lang={safe_language(language)}; Path=/; SameSite=Lax"),
               ("Content-Length", "0")]
    return safe_serialize("302 Found", headers, "")
