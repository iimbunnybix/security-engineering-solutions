"""Filename check that ran before Unicode normalisation, not after.

The attachment service rejects names containing "/", "\\" or "..", then
NFKC-normalises the name so files from macOS, Windows and phone keyboards
are stored consistently. NFKC maps full-width and compatibility characters
to ASCII: "／" (U+FF0F) becomes "/" and "‥" (U+2025, two-dot leader) becomes
"..". A name like "‥／‥／config／app.ini" passes the check and, once
normalised, is written two folders above the tenant's upload directory.

The fix normalises FIRST, validates the exact string that will be used, and
then confirms the resolved path is still inside the tenant directory.
"""
from __future__ import annotations

import unicodedata
from pathlib import Path

UNICODE_FORM = "NFKC"
FORBIDDEN_SUBSTRINGS = ("/", "\\", "..", "\x00")
MAX_FILENAME_LENGTH = 255


class UnsafeFilename(ValueError):
    """The filename could escape or misuse the upload directory."""


def check_filename(filename: str) -> None:
    """Reject names that are empty, too long, hidden or contain path syntax."""
    if not filename or len(filename) > MAX_FILENAME_LENGTH:
        raise UnsafeFilename("filename is empty or too long")
    if filename.startswith("."):
        raise UnsafeFilename("hidden files are not allowed")
    for forbidden in FORBIDDEN_SUBSTRINGS:
        if forbidden in filename:
            raise UnsafeFilename(f"filename contains {forbidden!r}")


def tenant_directory(storage_root: Path, tenant: str) -> Path:
    """Each tenant's uploads live under <root>/tenants/<tenant>/."""
    directory = storage_root / "tenants" / tenant
    directory.mkdir(parents=True, exist_ok=True)
    return directory


# --- Original code: validate, then normalise ---------------------------------

def naive_save(storage_root: Path, tenant: str, filename: str, data: bytes) -> Path:
    """Check the raw name, then store under its normalised form."""
    check_filename(filename)
    # BUG: the string checked above is not the string used below.
    stored_name = unicodedata.normalize(UNICODE_FORM, filename)
    target = tenant_directory(storage_root, tenant) / stored_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return target


# --- Fixed code: normalise, then validate the final string --------------------

def contained_path(directory: Path, filename: str) -> Path:
    """Resolve directory/filename and refuse anything that lands outside it."""
    base = directory.resolve()
    target = (base / filename).resolve()
    # Defence in depth: even if a future change lets path syntax through,
    # a path outside the tenant directory is never opened.
    if target.parent != base:
        raise UnsafeFilename("resolved path leaves the tenant directory")
    return target


def safe_save(storage_root: Path, tenant: str, filename: str, data: bytes) -> Path:
    """Store an upload under a name that is checked in its final form."""
    stored_name = unicodedata.normalize(UNICODE_FORM, filename)
    check_filename(stored_name)
    target = contained_path(tenant_directory(storage_root, tenant), stored_name)
    target.write_bytes(data)
    return target
