"""Deprovisioning an employee did not end their existing sessions or tokens.

When HR offboarded someone, the identity provider sent a SCIM request and the
internal admin app marked the account inactive. But the app only checked that a
session or API token existed and had not expired; it never looked at the
account again. A 90-day token issued before offboarding kept working for weeks.

The fix does two things: deprovisioning revokes every session and token the
user holds, and every request re-checks that the account is still active, so a
token that was missed (or issued by a race) still fails closed.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

DAY_SECONDS = 24 * 60 * 60
# Long-lived tokens for scripts and the "remember me" option of the admin app.
TOKEN_LIFETIME_SECONDS = 90 * DAY_SECONDS
TOKEN_BYTES = 32


class FakeClock:
    """A clock the tests can move forward."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class AccessDenied(Exception):
    """The request is not authenticated; maps to HTTP 401."""


@dataclass
class Token:
    user_id: str
    expires_at: float
    revoked: bool = False


@dataclass
class AccessService:
    """Users known to the app and the tokens it has issued."""

    clock: FakeClock
    active_users: dict[str, bool] = field(default_factory=dict)
    tokens: dict[str, Token] = field(default_factory=dict)

    def add_user(self, user_id: str) -> None:
        """SCIM create: the user may now log in."""
        self.active_users[user_id] = True

    def log_in(self, user_id: str) -> str:
        """Issue a new random token to an active user."""
        if not self.active_users.get(user_id, False):
            raise AccessDenied(f"user {user_id} is not active")
        token_value = secrets.token_urlsafe(TOKEN_BYTES)
        self.tokens[token_value] = Token(user_id, self.clock.now + TOKEN_LIFETIME_SECONDS)
        return token_value

    def reactivate(self, user_id: str) -> None:
        """SCIM re-enable: the user may log in again (old tokens stay revoked)."""
        self.active_users[user_id] = True


def naive_deprovision(service: AccessService, user_id: str) -> None:
    """Original SCIM handler: flips the flag and nothing else."""
    service.active_users[user_id] = False


def naive_authenticate(service: AccessService, token_value: str) -> str:
    """Original check: the token exists and has not expired. The account is never consulted."""
    token = service.tokens.get(token_value)
    if token is None or service.clock.now >= token.expires_at:
        raise AccessDenied("invalid or expired token")
    return token.user_id


def deprovision(service: AccessService, user_id: str) -> int:
    """Fixed SCIM handler: deactivate the user and revoke every token they hold.

    Returns how many tokens were revoked, which goes into the audit log so the
    security team can see the offboarding actually cut access.
    """
    service.active_users[user_id] = False
    revoked_count = 0
    for token in service.tokens.values():
        if token.user_id == user_id and not token.revoked:
            token.revoked = True
            revoked_count += 1
    return revoked_count


def authenticate(service: AccessService, token_value: str) -> str:
    """Fixed check: token valid, not revoked, AND the account is active right now.

    The account check is the safety net: if revocation missed a token (a token
    issued in a race with offboarding, a cache that was not cleared), the request
    still fails. Unknown users are treated as inactive (fail closed).
    """
    token = service.tokens.get(token_value)
    if token is None or service.clock.now >= token.expires_at:
        raise AccessDenied("invalid or expired token")
    if token.revoked:
        raise AccessDenied("token revoked")
    if not service.active_users.get(token.user_id, False):
        raise AccessDenied(f"user {token.user_id} is not active")
    return token.user_id
