"""Permission checks written as ``assert`` vanished in production.

The account service guarded admin actions with ``assert user.is_admin``.
In tests and on laptops that raises AssertionError for non-admins. The
production image starts Python with ``-O`` (``PYTHONOPTIMIZE=1``) to drop
debug code, and ``-O`` removes every assert statement, so the check was gone
and any logged-in user could delete accounts.

The fix makes every security check an explicit ``if`` that raises a dedicated
exception, which no interpreter flag can remove, and adds a test that runs the
check under ``python -O``.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class User:
    user_id: str
    is_admin: bool = False


@dataclass
class AccountStore:
    accounts: set[str] = field(default_factory=set)


class PermissionDenied(Exception):
    """The caller may not do this; maps to HTTP 403.

    Deliberately not a subclass of AssertionError: code that catches
    AssertionError for test helpers must never swallow an authorization failure.
    """


def naive_delete_account(store: AccountStore, actor: User, account_id: str) -> None:
    """Original handler: the admin check is an assert, which python -O deletes."""
    assert actor.is_admin, "only admins may delete accounts"
    store.accounts.discard(account_id)


def require_admin(actor: User) -> None:
    """Raise PermissionDenied unless the actor is an admin; never optimised away."""
    if not actor.is_admin:
        raise PermissionDenied(f"user {actor.user_id} may not perform admin actions")


def delete_account(store: AccountStore, actor: User, account_id: str) -> None:
    """Fixed handler: an explicit check that runs under every interpreter flag."""
    require_admin(actor)
    store.accounts.discard(account_id)


def asserts_are_enabled() -> bool:
    """True when assert statements run (no -O flag); useful for a startup log line."""
    return __debug__
