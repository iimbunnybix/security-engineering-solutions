"""Bind password-reset links to the account's current email so changing it kills old links.

Reset links were stateless signed tokens over (user id, expiry). An attacker who
had broken into a customer's old mailbox requested a reset link. The customer
noticed and moved the account to a new email address, but the link in the old
mailbox stayed valid for 24 hours, and the attacker used it to take the account.
The fix signs a fingerprint of the email (and password hash) the link was sent
for; when either changes, every earlier link stops verifying.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

RESET_LINK_LIFETIME_SECONDS = 24 * 3600
SIGNING_KEY = os.urandom(32)          # in production: loaded from the secret store


@dataclass
class User:
    user_id: int
    email: str
    password_hash: str


class InvalidResetLink(Exception):
    """Maps to 'this link is invalid or has expired'."""


def sign(message: str) -> str:
    return hmac.new(SIGNING_KEY, message.encode(), hashlib.sha256).hexdigest()


def naive_make_link_token(user: User, now: int) -> str:
    """Original token: only who and until when, so it ignores later account changes."""
    expires = now + RESET_LINK_LIFETIME_SECONDS
    payload = f"{user.user_id}.{expires}"
    return f"{payload}.{sign(payload)}"


def naive_verify(token: str, users: dict[int, User], now: int) -> User:
    user_id_text, expires_text, signature = token.split(".")
    payload = f"{user_id_text}.{expires_text}"
    if not hmac.compare_digest(sign(payload), signature) or now >= int(expires_text):
        raise InvalidResetLink()
    return users[int(user_id_text)]


def account_fingerprint(user: User) -> str:
    """A short digest of the account state a link is valid for.

    Including the email means a link only works while the account still has
    the address it was mailed to; including the password hash makes the link
    die once any password change (including this reset) has happened.
    """
    state = f"{user.email.lower()}\n{user.password_hash}"
    return hashlib.sha256(state.encode()).hexdigest()[:32]


def make_link_token(user: User, now: int) -> str:
    """Token = user id, expiry and a signature that also covers the fingerprint."""
    expires = now + RESET_LINK_LIFETIME_SECONDS
    payload = f"{user.user_id}.{expires}"
    # The fingerprint is signed but not sent: the server recomputes it from
    # the current account, so any change makes the signature mismatch.
    signature = sign(f"{payload}.{account_fingerprint(user)}")
    return f"{payload}.{signature}"


def parse_token(token: str) -> tuple[int, int, str]:
    """Split a token into (user id, expiry, signature) or reject it as malformed."""
    parts = token.split(".")
    if len(parts) != 3 or not parts[0].isdigit() or not parts[1].isdigit():
        raise InvalidResetLink()
    return int(parts[0]), int(parts[1]), parts[2]


def verify(token: str, users: dict[int, User], now: int) -> User:
    """Return the user a valid link belongs to, or raise InvalidResetLink."""
    user_id, expires, signature = parse_token(token)
    user = users.get(user_id)
    if user is None or now >= expires:
        raise InvalidResetLink()
    expected = sign(f"{user_id}.{expires}.{account_fingerprint(user)}")
    if not hmac.compare_digest(expected, signature):
        raise InvalidResetLink()
    return user


def change_email(user: User, new_email: str) -> None:
    user.email = new_email


def reset_password(token: str, users: dict[int, User], new_password_hash: str, now: int) -> User:
    """Use a link: verify it, then set the new password (which also invalidates it)."""
    user = verify(token, users, now)
    user.password_hash = new_password_hash
    return user
