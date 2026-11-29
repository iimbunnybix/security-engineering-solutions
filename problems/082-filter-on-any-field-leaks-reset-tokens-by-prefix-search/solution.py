"""A generic ?filter= parameter let users search on secret columns.

The team-directory API accepted filters like ``reset_token__startswith=a``
on *any* model field, though the response serialiser hid secret fields.
The secret never appeared in a response, but whether the result list was
empty did. By guessing one character at a time, an attacker recovered a
colleague's password-reset token in a few hundred requests, then took over
the account.

The fix allowlists which fields can be filtered and which operators each
field supports, and rejects everything else with an error, so hidden fields
can't be used as a yes/no oracle.
"""
from __future__ import annotations

from dataclasses import dataclass

TOKEN_ALPHABET = "0123456789abcdef"

# WHY: an explicit allowlist. A new column is not filterable until someone
# decides it is safe, the opposite of the original "every field" default.
FILTERABLE_FIELDS: dict[str, frozenset[str]] = {
    "name": frozenset({"exact", "startswith", "contains"}),
    "team": frozenset({"exact"}),
    "email": frozenset({"exact"}),
}
PUBLIC_FIELDS = ("user_id", "name", "team", "email")


class FilterRejected(ValueError):
    pass


@dataclass
class User:
    user_id: int
    name: str
    team: str
    email: str
    password_hash: str
    reset_token: str


def matches(value: str, operator: str, expected: str) -> bool:
    """Apply one comparison operator."""
    if operator == "exact":
        return value == expected
    if operator == "startswith":
        return value.startswith(expected)
    if operator == "contains":
        return expected in value
    raise FilterRejected(f"unknown operator {operator!r}")


def split_filter_key(key: str) -> tuple[str, str]:
    """``"name__startswith"`` -> ("name", "startswith"); bare field means exact."""
    if "__" in key:
        field_name, operator = key.split("__", 1)
        return field_name, operator
    return key, "exact"


def serialise(user: User) -> dict[str, object]:
    """Only public fields ever leave the API."""
    result = {}
    for field_name in PUBLIC_FIELDS:
        result[field_name] = getattr(user, field_name)
    return result


def naive_list_users(users: list[User], filters: dict[str, str]) -> list[dict[str, object]]:
    """Original endpoint: filters on any attribute, then hides secrets in output."""
    selected = []
    for user in users:
        keep = True
        for key, expected in filters.items():
            field_name, operator = split_filter_key(key)
            if not matches(str(getattr(user, field_name)), operator, expected):
                keep = False
        if keep:
            selected.append(serialise(user))
    return selected


def validate_filters(filters: dict[str, str]) -> list[tuple[str, str, str]]:
    """Reject any field or operator not on the allowlist."""
    parsed = []
    for key, expected in filters.items():
        field_name, operator = split_filter_key(key)
        allowed_operators = FILTERABLE_FIELDS.get(field_name)
        if allowed_operators is None:
            # WHY: same error for "hidden" and "doesn't exist", so the
            # error itself doesn't reveal which secret columns exist.
            raise FilterRejected(f"cannot filter on {field_name!r}")
        if operator not in allowed_operators:
            raise FilterRejected(f"operator {operator!r} not allowed on {field_name!r}")
        parsed.append((field_name, operator, expected))
    return parsed


def list_users(users: list[User], filters: dict[str, str]) -> list[dict[str, object]]:
    """Fixed endpoint: validate filters first, then apply them."""
    parsed = validate_filters(filters)
    selected = []
    for user in users:
        keep = True
        for field_name, operator, expected in parsed:
            if not matches(str(getattr(user, field_name)), operator, expected):
                keep = False
        if keep:
            selected.append(serialise(user))
    return selected


def extract_token_by_prefix(list_endpoint, users: list[User], victim_email: str,
                            token_length: int) -> tuple[str, int]:
    """Attacker's script: grow a prefix one character at a time.

    Returns (recovered token, number of requests sent).
    """
    recovered = ""
    requests_sent = 0
    for _ in range(token_length):
        for candidate in TOKEN_ALPHABET:
            requests_sent += 1
            filters = {"email": victim_email, "reset_token__startswith": recovered + candidate}
            if list_endpoint(users, filters):
                recovered += candidate
                break
    return recovered, requests_sent
