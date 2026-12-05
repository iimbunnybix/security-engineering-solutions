"""User API responses leak password hashes and MFA secrets by serializing the whole record.

The profile endpoint and the team member list returned ``asdict(user)``: every
column of the user row, including ``password_hash``, ``mfa_secret`` and
``reset_token``. The web app only displayed name and avatar, so nobody noticed,
but anyone reading the JSON in the browser's network tab saw them for every
teammate. New columns added later leaked automatically too.

The fix replaces "dump everything, maybe strip a few fields" with explicit
allowlists per audience (public, self, admin). A field is only sent if it is
named in the allowlist for that audience, so a new column is hidden until
someone decides who may see it. ``SENSITIVE_FIELDS`` is checked at import
time so an allowlist can never include a secret by mistake.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from enum import Enum


@dataclass
class User:
    """The full database row. Never send this object to a client as-is."""
    user_id: int
    display_name: str
    avatar_url: str
    email: str
    role: str
    password_hash: str
    mfa_secret: str | None = None
    reset_token: str | None = None
    failed_login_count: int = 0
    is_fraud_flagged: bool = False
    internal_notes: str = ""
    last_login_ip: str = ""
    # Added by a later migration; nobody updated a denylist for it.
    stripe_customer_id: str = ""


class Audience(Enum):
    """Who is asking: decides which fields they may see."""
    PUBLIC = "public"   # any signed-in teammate looking at someone else
    SELF = "self"       # the user looking at their own profile
    ADMIN = "admin"     # a workspace admin managing members


# Credentials and internal risk data: no audience ever receives these.
SENSITIVE_FIELDS = frozenset({
    "password_hash", "mfa_secret", "reset_token", "failed_login_count",
    "is_fraud_flagged", "internal_notes", "stripe_customer_id",
})

PUBLIC_FIELDS = ("user_id", "display_name", "avatar_url")
SELF_FIELDS = PUBLIC_FIELDS + ("email", "role")
ADMIN_FIELDS = SELF_FIELDS + ("last_login_ip",)

ALLOWED_FIELDS: dict[Audience, tuple[str, ...]] = {
    Audience.PUBLIC: PUBLIC_FIELDS,
    Audience.SELF: SELF_FIELDS,
    Audience.ADMIN: ADMIN_FIELDS,
}


# ---------------------------------------------------------------- original
def naive_serialize_user(user: User) -> dict:
    """ORIGINAL: send every column of the row."""
    return asdict(user)


def denylist_serialize_user(user: User) -> dict:
    """ORIGINAL 'fix': strip the fields someone remembered to list."""
    data = asdict(user)
    for name in ("password_hash", "mfa_secret", "reset_token"):
        data.pop(name, None)
    return data


# --------------------------------------------------------------------- fix
def check_allowlists(
        allowlists: dict[Audience, tuple[str, ...]] = ALLOWED_FIELDS) -> None:
    """Fail fast if any allowlist names a sensitive or non-existent field.

    Running this at import time turns a careless allowlist edit into a crash
    in tests and at startup instead of a silent leak in production.
    """
    known_fields = {model_field.name for model_field in fields(User)}
    for audience, allowed in allowlists.items():
        for name in allowed:
            if name in SENSITIVE_FIELDS:
                raise ValueError(f"{audience.value} allowlist exposes {name}")
            if name not in known_fields:
                raise ValueError(f"{audience.value} allowlist names unknown field {name}")


def audience_for(viewer: User, subject: User) -> Audience:
    """Pick the audience from who is viewing whom, never from a request flag."""
    if viewer.user_id == subject.user_id:
        return Audience.SELF
    if viewer.role == "admin":
        return Audience.ADMIN
    return Audience.PUBLIC


def serialize_user(user: User, audience: Audience) -> dict:
    """Copy only the fields allowed for this audience, in allowlist order."""
    output = {}
    for name in ALLOWED_FIELDS[audience]:
        output[name] = getattr(user, name)
    return output


def get_user_response(viewer: User, subject: User) -> dict:
    """GET /api/users/<id>: the subject as the viewer is allowed to see it."""
    return serialize_user(subject, audience_for(viewer, subject))


def list_team_response(viewer: User, team: list[User]) -> list[dict]:
    """GET /api/team: each member serialized for this particular viewer."""
    members = []
    for member in team:
        members.append(get_user_response(viewer, member))
    return members


check_allowlists()
