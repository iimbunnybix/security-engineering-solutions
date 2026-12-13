"""The password step logged users in fully; MFA was only a redirect in the browser.

After a correct password the login endpoint stored the user id in the session
and told the browser to go to the MFA page. Every other endpoint only checked
that the session had a user id, so an attacker with a phished password could
skip the MFA page and call the account API directly. The fix gives the
session an explicit state: a correct password only creates a short-lived
"MFA pending" state that no protected endpoint accepts, and the user id is
set (in a fresh session) only after the second factor is verified.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field

HTTP_OK = 200
HTTP_UNAUTHORIZED = 401
MFA_PENDING_TTL_SECONDS = 300
PBKDF2_ITERATIONS = 1_000   # kept low so tests are fast; use 600,000+ in production


class FakeClock:
    def __init__(self, now: float = 0.0):
        self.now = now


@dataclass
class User:
    user_id: str
    salt: bytes
    password_hash: bytes
    mfa_code: str   # stands in for a TOTP check; generated at runtime in tests


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def make_user(user_id: str, password: str, mfa_code: str) -> User:
    salt = os.urandom(16)
    return User(user_id, salt, hash_password(password, salt), mfa_code)


def password_matches(user: User, password: str) -> bool:
    return hmac.compare_digest(hash_password(password, user.salt), user.password_hash)


@dataclass
class Session:
    session_id: str = field(default_factory=lambda: secrets.token_urlsafe(16))
    data: dict = field(default_factory=dict)


class NaiveAuth:
    """Original flow: the password step alone produces a logged-in session."""

    def __init__(self, users: dict[str, User]):
        self.users = users

    def submit_password(self, session: Session, user_id: str, password: str) -> dict:
        user = self.users.get(user_id)
        if user is None or not password_matches(user, password):
            return {"status": HTTP_UNAUTHORIZED}
        # Bug: the session is fully authenticated before the second factor.
        session.data["user_id"] = user_id
        return {"status": HTTP_OK, "next": "/mfa"}

    def get_account(self, session: Session) -> dict:
        if "user_id" not in session.data:
            return {"status": HTTP_UNAUTHORIZED}
        return {"status": HTTP_OK, "account": session.data["user_id"]}


class TwoStepAuth:
    """Fixed flow: explicit session states, and only the final one is accepted."""

    def __init__(self, users: dict[str, User], clock: FakeClock):
        self.users = users
        self.clock = clock

    def submit_password(self, session: Session, user_id: str, password: str) -> dict:
        """Step 1: remember who passed the password check, but grant nothing."""
        user = self.users.get(user_id)
        if user is None or not password_matches(user, password):
            return {"status": HTTP_UNAUTHORIZED}
        session.data.clear()
        session.data["mfa_pending_user"] = user_id
        session.data["mfa_pending_since"] = self.clock.now
        return {"status": HTTP_OK, "next": "/mfa"}

    def pending_user(self, session: Session) -> User | None:
        """The user waiting for MFA in this session, if the wait has not expired."""
        user_id = session.data.get("mfa_pending_user")
        if user_id is None:
            return None
        if self.clock.now - session.data["mfa_pending_since"] > MFA_PENDING_TTL_SECONDS:
            return None
        return self.users.get(user_id)

    def submit_mfa(self, session: Session, code: str) -> tuple[dict, Session]:
        """Step 2: on a valid code, issue a NEW session that is fully logged in."""
        user = self.pending_user(session)
        # The user comes from the session, never from the request, so a code
        # for one account cannot finish another account's login.
        if user is None or not hmac.compare_digest(code, user.mfa_code):
            return {"status": HTTP_UNAUTHORIZED}, session
        session.data.clear()
        fresh = Session()
        fresh.data["user_id"] = user.user_id
        return {"status": HTTP_OK}, fresh

    def get_account(self, session: Session) -> dict:
        """Protected endpoints accept only a session that finished both steps."""
        if "user_id" not in session.data:
            return {"status": HTTP_UNAUTHORIZED}
        return {"status": HTTP_OK, "account": session.data["user_id"]}
