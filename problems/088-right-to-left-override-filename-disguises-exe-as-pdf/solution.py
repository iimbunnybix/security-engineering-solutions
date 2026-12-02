"""Stop invisible Unicode control characters from disguising uploaded file names.

A file-sharing app showed upload names exactly as the uploader typed them.
The Unicode "right-to-left override" character (U+202E) makes everything
after it render backwards, so ``"invoice_" + U+202E + "fdp.exe"`` is *shown*
as ``invoice_exe.pdf`` while the real extension is ``.exe``. Recipients
downloaded and ran what looked like a PDF.

The fix rejects new names containing any invisible formatting character
(Unicode category ``Cf``: bidi overrides/isolates, zero-width characters),
renders already-stored names with those characters made visible, and works
out the extension from the real code points, never from what the screen shows.
"""
from __future__ import annotations

import os
import unicodedata

# Unicode general category for invisible "format" characters. It contains all
# bidi embedding/override/isolate controls (U+202A-U+202E, U+2066-U+2069),
# the LRM/RLM/ALM marks and zero-width characters such as U+200B.
FORMAT_CHARACTER_CATEGORY = "Cf"
MAX_NAME_LENGTH = 255
EXECUTABLE_EXTENSIONS = frozenset({
    ".exe", ".scr", ".com", ".bat", ".cmd", ".msi", ".js", ".vbs", ".jar", ".ps1",
})


class UnsafeFilename(ValueError):
    """Raised when an uploaded file name could mislead the person who sees it."""


def naive_clean_name(name: str) -> str:
    """Original version: only strip directory parts, keep everything else.

    Path separators were handled, but invisible characters were kept, so the
    name could look completely different from what it really is.
    """
    return os.path.basename(name.replace("\\", "/"))


def find_format_characters(name: str) -> list[tuple[int, str]]:
    """Return (position, 'U+XXXX') for every invisible formatting character."""
    found: list[tuple[int, str]] = []
    for position, character in enumerate(name):
        if unicodedata.category(character) == FORMAT_CHARACTER_CATEGORY:
            found.append((position, f"U+{ord(character):04X}"))
    return found


def validate_upload_name(name: str) -> str:
    """Return a safe stored name, or raise ``UnsafeFilename``.

    We reject instead of silently stripping: a name built with an override is
    a deliberate disguise, and the uploader should see why it was refused.
    Right-to-left *letters* (Arabic, Hebrew) are fine; only the invisible
    control characters that reorder text are refused.
    """
    cleaned = naive_clean_name(name)
    if not cleaned or cleaned in (".", ".."):
        raise UnsafeFilename("empty file name")
    if len(cleaned) > MAX_NAME_LENGTH:
        raise UnsafeFilename("file name is too long")
    hidden = find_format_characters(cleaned)
    if hidden:
        codes = ", ".join(code for _, code in hidden)
        raise UnsafeFilename(f"file name contains invisible characters: {codes}")
    return cleaned


def escape_for_display(name: str) -> str:
    """Show names that are already stored with their hidden characters visible.

    Files uploaded before the fix still exist; replacing each control
    character with a ``[U+202E]`` marker makes the disguise obvious instead
    of letting the browser apply it.
    """
    pieces: list[str] = []
    for character in name:
        if unicodedata.category(character) == FORMAT_CHARACTER_CATEGORY:
            pieces.append(f"[U+{ord(character):04X}]")
        else:
            pieces.append(character)
    return "".join(pieces)


def real_extension(name: str) -> str:
    """Return the lower-case extension from the actual code points.

    Invisible characters are removed first so ``.e<ZWSP>xe`` still counts
    as ``.exe``.
    """
    visible_only = "".join(
        character for character in name
        if unicodedata.category(character) != FORMAT_CHARACTER_CATEGORY
    )
    return os.path.splitext(visible_only)[1].lower()


def needs_executable_warning(name: str) -> bool:
    """True if downloading this file should show an 'this is a program' warning."""
    return real_extension(name) in EXECUTABLE_EXTENSIONS
