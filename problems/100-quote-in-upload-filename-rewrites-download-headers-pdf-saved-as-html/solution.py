"""Build a safe Content-Disposition header for user-uploaded files.

The file-sharing service sent downloads with
``Content-Disposition: attachment; filename="<original name>"``, pasting the
uploader's filename in unescaped. A quote ends the filename early, a ``;``
adds parameters, and CR/LF starts new headers, so a crafted name could make
the browser save "invoice.pdf" as "invoice.html" (which then runs as a
local web page) or inject arbitrary response headers such as a
``Content-Type: text/html`` that renders the upload as a page on our domain.

The fix always sends ``attachment``, rejects control characters, adds an
ASCII-only fallback ``filename=`` with every risky character replaced, and
carries the real name in ``filename*=UTF-8''<percent-encoded>`` (RFC 6266 /
RFC 8187). ``X-Content-Type-Options: nosniff`` stops MIME sniffing.
"""
from __future__ import annotations

from urllib.parse import quote, unquote

FALLBACK_REPLACEMENT = "_"
DEFAULT_FILENAME = "download"
MAX_FILENAME_LENGTH = 255
# Printable ASCII is 0x20-0x7E; anything outside is replaced in the fallback.
FIRST_PRINTABLE_ASCII = 0x20
LAST_PRINTABLE_ASCII = 0x7E
# Characters with meaning inside a quoted header value or a file path.
FALLBACK_UNSAFE_CHARACTERS = ('"', "\\", ";", "/", "%")
# Unreserved characters (RFC 3986) are the only ones left unencoded in filename*.
RFC5987_SAFE_CHARACTERS = "!#$&+-.^_`|~"


class UnsafeFilenameError(ValueError):
    """The filename contains characters no header may carry."""


def naive_download_headers(filename: str) -> list[tuple[str, str]]:
    """ORIGINAL: the uploader's filename is pasted between quotes."""
    return [("Content-Disposition", f'attachment; filename="{filename}"'),
            ("Content-Type", "application/octet-stream")]


def serialize_headers(headers: list[tuple[str, str]]) -> str:
    """Render headers as they go on the wire (one 'Name: value' per CRLF line)."""
    lines = []
    for name, value in headers:
        lines.append(f"{name}: {value}")
    return "\r\n".join(lines) + "\r\n"


def parse_disposition(header_value: str) -> tuple[str, dict[str, str]]:
    """Simplified browser-style parser: split on ';', first key wins.

    Returns (disposition type, parameters). Like many real parsers it does not
    understand quotes, which is what makes the naive header exploitable.
    """
    parts = header_value.split(";")
    disposition_type = parts[0].strip().lower()
    parameters: dict[str, str] = {}
    for part in parts[1:]:
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        key = key.strip().lower()
        if key not in parameters:
            parameters[key] = value.strip().strip('"')
    return disposition_type, parameters


def browser_saved_filename(header_value: str) -> str:
    """The name a modern browser saves under: filename* wins over filename.

    RFC 6266 section 4.3 tells clients to prefer filename* when both exist.
    """
    _type, parameters = parse_disposition(header_value)
    if "filename*" in parameters:
        encoded = parameters["filename*"].split("''", 1)[-1]
        return unquote(encoded, encoding="utf-8")
    return parameters.get("filename", DEFAULT_FILENAME)


def validate_filename(filename: str) -> None:
    """Refuse control characters (CR, LF, NUL, DEL...) and absurd lengths."""
    if len(filename) > MAX_FILENAME_LENGTH:
        raise UnsafeFilenameError("filename too long")
    for character in filename:
        code_point = ord(character)
        if code_point < FIRST_PRINTABLE_ASCII or code_point == 0x7F:
            raise UnsafeFilenameError(f"control character {code_point:#04x} in filename")


def ascii_fallback_filename(filename: str) -> str:
    """ASCII-only name for old clients: risky or non-ASCII characters become '_'."""
    safe_characters = []
    for character in filename:
        code_point = ord(character)
        is_printable_ascii = FIRST_PRINTABLE_ASCII <= code_point <= LAST_PRINTABLE_ASCII
        if is_printable_ascii and character not in FALLBACK_UNSAFE_CHARACTERS:
            safe_characters.append(character)
        else:
            safe_characters.append(FALLBACK_REPLACEMENT)
    fallback = "".join(safe_characters).strip(" .")
    # A name that is all dots/spaces would be empty or "..": use a default.
    return fallback or DEFAULT_FILENAME


def encoded_filename(filename: str) -> str:
    """RFC 8187 ext-value: UTF-8, percent-encoded, no quotes needed."""
    return "UTF-8''" + quote(filename, safe=RFC5987_SAFE_CHARACTERS)


def safe_download_headers(filename: str) -> list[tuple[str, str]]:
    """FIX: always 'attachment', escaped name, and no MIME sniffing."""
    validate_filename(filename)
    if filename.strip() == "":
        filename = DEFAULT_FILENAME
    disposition = (f'attachment; filename="{ascii_fallback_filename(filename)}"; '
                   f"filename*={encoded_filename(filename)}")
    return [("Content-Disposition", disposition),
            ("Content-Type", "application/octet-stream"),
            # Without nosniff some browsers guess "text/html" from the bytes.
            ("X-Content-Type-Options", "nosniff")]
