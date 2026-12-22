"""Bind a child resource to the parent named in the URL before authorising it.

The document API serves GET /projects/{project_id}/files/{file_id}. It checked
that the caller was a member of project_id and then loaded the file by
file_id alone. A member of any project could ask for
/projects/<my project>/files/<someone else's file id> and get it, because
nothing checked that the file belonged to that project. This module loads
files only through the project ("WHERE id = ? AND project_id = ?"), so a file
from another project is "not found", for reads and deletes alike.
"""
from __future__ import annotations

from dataclasses import dataclass, field


class Forbidden(Exception):
    """Caller is not a member of the project (HTTP 403)."""


class NotFound(Exception):
    """No such file in this project (HTTP 404); also used for other projects' files."""


@dataclass(frozen=True)
class StoredFile:
    file_id: int
    project_id: int
    name: str
    content: bytes


@dataclass
class DocumentStore:
    files: dict[int, StoredFile] = field(default_factory=dict)
    members: dict[int, set[str]] = field(default_factory=dict)

    def add_file(self, stored_file: StoredFile) -> None:
        self.files[stored_file.file_id] = stored_file

    def add_member(self, project_id: int, user: str) -> None:
        self.members.setdefault(project_id, set()).add(user)


def require_membership(store: DocumentStore, user: str, project_id: int) -> None:
    """Raise Forbidden unless the user belongs to the project."""
    if user not in store.members.get(project_id, set()):
        raise Forbidden(f"{user} is not a member of project {project_id}")


def naive_download(store: DocumentStore, user: str, project_id: int, file_id: int) -> bytes:
    """Original handler: checks the URL's project, then trusts the file id."""
    require_membership(store, user, project_id)
    stored_file = store.files.get(file_id)
    if stored_file is None:
        raise NotFound(f"file {file_id}")
    return stored_file.content


def get_file_in_project(store: DocumentStore, project_id: int, file_id: int) -> StoredFile:
    """The only way handlers load a file: by id AND parent project.

    A file that exists in another project gets the same NotFound as a missing
    one, so the response does not reveal which ids exist elsewhere.
    """
    stored_file = store.files.get(file_id)
    if stored_file is None or stored_file.project_id != project_id:
        raise NotFound(f"file {file_id} in project {project_id}")
    return stored_file


def download(store: DocumentStore, user: str, project_id: int, file_id: int) -> bytes:
    """Fixed GET handler: membership of the project, then a project-scoped lookup."""
    require_membership(store, user, project_id)
    return get_file_in_project(store, project_id, file_id).content


def delete(store: DocumentStore, user: str, project_id: int, file_id: int) -> None:
    """Fixed DELETE handler: same scoped lookup before removing anything."""
    require_membership(store, user, project_id)
    stored_file = get_file_in_project(store, project_id, file_id)
    del store.files[stored_file.file_id]
