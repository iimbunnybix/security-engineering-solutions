"""Write sensitive files that are private from the first byte.

A payroll job wrote its export with open() and restricted the permissions
afterwards with chmod. New files are readable by every user on the server by
default, so another account could open the file while it was being written, and
an open file stays readable even after chmod. This version creates the file
with owner-only permissions in the first place.
"""
from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Iterable

OWNER_ONLY = 0o600             # read and write for the owner, nothing for others
NOT_OWNER = stat.S_IRWXG | stat.S_IRWXO


def naive_write_export(path: Path, lines: Iterable[str]) -> None:
    """Original: create with default permissions, lock down at the end."""
    with open(path, "w", encoding="utf-8") as export:
        for line in lines:
            export.write(line + "\n")
            export.flush()
    # Too late: whoever opened the file during the export can keep reading it.
    os.chmod(path, OWNER_ONLY)


def open_private_file(path: Path) -> int:
    """Create a new file that only its owner can open, and return its descriptor.

    O_EXCL refuses a path that already exists. Reusing an old file would keep
    its old permissions, and its old readers.
    """
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, OWNER_ONLY)


def write_export(path: Path, lines: Iterable[str]) -> None:
    """Fixed: the file is private before it holds any data.

    Raises FileExistsError if the path exists. If writing fails, the unfinished
    file is removed, so half an export is never left behind.
    """
    descriptor = open_private_file(path)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as export:
            for line in lines:
                export.write(line + "\n")
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def permissions(path: Path) -> int:
    """Only the permission bits, for example 0o644."""
    return stat.S_IMODE(path.stat().st_mode)


def others_have_access(path: Path) -> bool:
    """True if the file's group or any other user may do anything with it."""
    return bool(permissions(path) & NOT_OWNER)


def find_exposed_files(folder: Path) -> list[Path]:
    """Audit: list files below `folder` that are open to other users."""
    exposed = []
    for path in sorted(folder.rglob("*")):
        # A symbolic link has no useful permissions of its own.
        if path.is_file() and not path.is_symlink() and others_have_access(path):
            exposed.append(path)
    return exposed
