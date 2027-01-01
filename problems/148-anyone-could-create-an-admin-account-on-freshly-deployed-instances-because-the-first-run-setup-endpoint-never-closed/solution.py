"""Close the first-run setup endpoint for good once the first admin exists.

The self-hosted app shipped a /setup page that creates an admin account so a
new install can be configured. Nothing ever closed it and nothing checked who
was calling: anyone who found an instance (fresh or years old) could create
their own admin. Internet scanners find new instances within minutes.

The fix guards setup with a one-time token generated at install time and
shown only on the operator's console, compares it in constant time, claims
setup atomically so two racing requests cannot both win, and closes the
endpoint permanently once an admin exists.
"""
from __future__ import annotations

import hmac
import secrets
import threading
from dataclasses import dataclass, field
from typing import Callable

# 32 random bytes: far beyond online guessing, even without a rate limit.
SETUP_TOKEN_BYTES = 32


class SetupClosed(PermissionError):
    """Setup already happened; the endpoint no longer exists."""


class InvalidSetupToken(PermissionError):
    """The caller does not hold the token printed on the operator's console."""


@dataclass
class UserStore:
    """A tiny user table: username -> role."""
    roles: dict[str, str] = field(default_factory=dict)

    def has_admin(self) -> bool:
        """True once any admin account exists."""
        return "admin" in self.roles.values()

    def create(self, username: str, role: str) -> None:
        """Add a user; usernames are unique."""
        if username in self.roles:
            raise ValueError(f"user {username!r} already exists")
        self.roles[username] = role


# --- the original, vulnerable endpoint -----------------------------------------
def naive_setup(store: UserStore, username: str) -> None:
    """Original /setup: creates an admin for whoever asks, forever."""
    store.create(username, "admin")


# --- the fix -------------------------------------------------------------------
class SetupGate:
    """First-run setup that only the operator can use, exactly once."""

    def __init__(self, store: UserStore, console: Callable[[str], None] = print) -> None:
        self._store = store
        self._lock = threading.Lock()
        self._token: str | None = None
        # An instance upgraded from an old version may already have an admin:
        # then setup is closed from the start and no token is ever printed.
        if store.has_admin():
            return
        self._token = secrets.token_urlsafe(SETUP_TOKEN_BYTES)
        console(f"First-run setup token (shown once): {self._token}")

    @property
    def is_open(self) -> bool:
        """Whether the /setup endpoint should exist at all."""
        return self._token is not None

    def create_first_admin(self, presented_token: str, username: str) -> None:
        """Create the first admin if the token is right; then close setup for good."""
        # One lock around check-and-create: two requests racing with a valid
        # token must not both create an admin.
        with self._lock:
            if self._token is None or self._store.has_admin():
                self._token = None
                raise SetupClosed("setup has already been completed")
            # compare_digest takes the same time wherever the strings differ,
            # so response timing does not reveal the token prefix.
            if not hmac.compare_digest(presented_token.encode(), self._token.encode()):
                raise InvalidSetupToken("wrong setup token")
            self._store.create(username, "admin")
            # Forget the token: the endpoint is closed permanently.
            self._token = None
