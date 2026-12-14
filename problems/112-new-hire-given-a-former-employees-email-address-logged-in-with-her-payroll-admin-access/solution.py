"""SSO logins matched users by email, so a recycled address inherited old access.

The app linked each single sign-on login to a local account by the ``email``
claim. Email addresses are reused: when a former payroll admin's address was
later given to a new hire, the new hire's first login landed in her old
account, roles included. The fix links accounts by the identity provider's
stable subject id (``iss`` + ``sub``), which is never reassigned, and treats an
email that already belongs to a different subject as a conflict, not a match.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from itertools import count

DEFAULT_ROLES = frozenset({"employee"})


@dataclass(frozen=True)
class IdTokenClaims:
    """The parts of a verified OpenID Connect ID token this app uses."""
    issuer: str
    subject: str
    email: str


@dataclass
class LocalUser:
    user_id: int
    email: str
    roles: set[str]
    issuer: str | None = None
    subject: str | None = None
    needs_review: bool = False


class EmailOwnedByAnotherIdentity(Exception):
    """The email is linked to a different (issuer, subject): never auto-merge."""


@dataclass
class UserDirectory:
    users: list[LocalUser] = field(default_factory=list)
    _next_id: count = field(default_factory=lambda: count(1))

    def add(self, email: str, roles: set[str], issuer: str | None = None,
            subject: str | None = None) -> LocalUser:
        """Create a local account."""
        user = LocalUser(next(self._next_id), email, set(roles), issuer, subject)
        self.users.append(user)
        return user

    def find_by_email(self, email: str) -> LocalUser | None:
        """Case-insensitive email lookup (email domains are case-insensitive)."""
        for user in self.users:
            if user.email.lower() == email.lower():
                return user
        return None

    def find_by_subject(self, issuer: str, subject: str) -> LocalUser | None:
        """Lookup by the IdP's stable id; ``sub`` is only unique per issuer."""
        for user in self.users:
            if user.issuer == issuer and user.subject == subject:
                return user
        return None


# ---- original, vulnerable linking -------------------------------------------

def naive_sso_login(directory: UserDirectory, claims: IdTokenClaims) -> LocalUser:
    """Original code: whoever holds this email address *is* this account."""
    user = directory.find_by_email(claims.email)
    if user is None:
        user = directory.add(claims.email, set(DEFAULT_ROLES))
    return user


# ---- fixed linking ------------------------------------------------------------

def sso_login(directory: UserDirectory, claims: IdTokenClaims) -> LocalUser:
    """Link by (issuer, subject); use email only for display and first contact.

    Raises EmailOwnedByAnotherIdentity when the email is already tied to a
    different subject, so a person can never inherit someone else's account.
    """
    linked = directory.find_by_subject(claims.issuer, claims.subject)
    if linked is not None:
        # Email can change at the IdP (marriage, rename); keep it current.
        linked.email = claims.email
        return linked
    same_email = directory.find_by_email(claims.email)
    if same_email is not None:
        return resolve_email_collision(same_email, claims)
    return directory.add(claims.email, set(DEFAULT_ROLES), claims.issuer, claims.subject)


def resolve_email_collision(existing: LocalUser, claims: IdTokenClaims) -> LocalUser:
    """Decide what an unlinked login with an already-used email may do.

    An account that was never linked (created before SSO, or by invite) has no
    subject to compare against, so it is flagged for an admin to confirm the
    person rather than handed over. A linked account belongs to someone else.
    """
    if existing.subject is None:
        existing.needs_review = True
    raise EmailOwnedByAnotherIdentity(
        f"{claims.email} is linked to another identity; an admin must review")


def offboard(user: LocalUser) -> None:
    """Remove access when someone leaves. Their link stays so it is never reused."""
    user.roles.clear()
