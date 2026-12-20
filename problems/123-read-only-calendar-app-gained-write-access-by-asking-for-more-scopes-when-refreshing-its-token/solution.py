"""OAuth refresh-token grant that cannot widen the scopes a user consented to.

A user let a third-party scheduling app read her calendar ("calendar.read").
The authorization server's refresh endpoint copied whatever `scope` the client
sent on refresh into the new access token, so the app sent
"calendar.read calendar.write" and silently got write access it was never
granted. RFC 6749 section 6 says refreshed scopes must not include anything
the resource owner did not originally grant. This module keeps the consented
grant server-side and only ever issues a subset of it.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Callable

TOKEN_BYTES = 32
ACCESS_TOKEN_LIFETIME_SECONDS = 3600


class OAuthError(Exception):
    """An error returned to the client as {"error": code}."""

    def __init__(self, code: str, description: str) -> None:
        super().__init__(f"{code}: {description}")
        self.code = code


@dataclass(frozen=True)
class Grant:
    """What the user approved on the consent screen, stored by the server."""
    user_id: str
    client_id: str
    consented_scopes: frozenset[str]


@dataclass(frozen=True)
class AccessToken:
    token: str
    user_id: str
    client_id: str
    scopes: frozenset[str]
    expires_at: float


def parse_scope(scope: str | None) -> frozenset[str] | None:
    """Split a space-delimited scope string (RFC 6749 section 3.3).

    Returns None when the client sent no scope at all, which is different from
    an empty set: "omitted" means "same as before".
    """
    if scope is None:
        return None
    return frozenset(part for part in scope.split(" ") if part)


class AuthorizationServer:
    """In-memory token endpoint (stands in for the real OAuth server)."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self.clock = clock
        # refresh token -> the grant it was issued for (never what the client says).
        self.grants_by_refresh_token: dict[str, Grant] = {}
        self.access_tokens: dict[str, AccessToken] = {}

    def record_consent(self, user_id: str, client_id: str, scopes: str) -> str:
        """User approved the consent screen; return the client's refresh token."""
        grant = Grant(user_id, client_id, parse_scope(scopes) or frozenset())
        refresh_token = secrets.token_urlsafe(TOKEN_BYTES)
        self.grants_by_refresh_token[refresh_token] = grant
        return refresh_token

    def _issue_access_token(self, grant: Grant, scopes: frozenset[str]) -> AccessToken:
        """Mint an access token for exactly the given scopes."""
        access = AccessToken(
            token=secrets.token_urlsafe(TOKEN_BYTES),
            user_id=grant.user_id,
            client_id=grant.client_id,
            scopes=scopes,
            expires_at=self.clock() + ACCESS_TOKEN_LIFETIME_SECONDS,
        )
        self.access_tokens[access.token] = access
        return access

    def _grant_for(self, refresh_token: str, client_id: str) -> Grant:
        """Look up the stored grant and make sure this client owns it."""
        grant = self.grants_by_refresh_token.get(refresh_token)
        if grant is None or grant.client_id != client_id:
            raise OAuthError("invalid_grant", "unknown refresh token")
        return grant

    def naive_refresh(self, refresh_token: str, client_id: str, scope: str | None) -> AccessToken:
        """Original endpoint: trusts the requested scope. Vulnerable."""
        grant = self._grant_for(refresh_token, client_id)
        requested = parse_scope(scope)
        # The bug: the client's wish list becomes the token's permissions.
        scopes = requested if requested is not None else grant.consented_scopes
        return self._issue_access_token(grant, scopes)

    def refresh(self, refresh_token: str, client_id: str, scope: str | None) -> AccessToken:
        """Fixed endpoint: the new token is limited to the consented grant.

        - scope omitted          -> the full original grant
        - scope is a subset      -> exactly that subset (down-scoping is fine)
        - scope asks for more    -> invalid_scope, nothing issued
        """
        grant = self._grant_for(refresh_token, client_id)
        requested = parse_scope(scope)
        if requested is None:
            return self._issue_access_token(grant, grant.consented_scopes)
        if not requested:
            raise OAuthError("invalid_scope", "empty scope")
        extra = requested - grant.consented_scopes
        if extra:
            # Reject rather than silently trim, so the client learns it must
            # send the user back through the consent screen.
            raise OAuthError("invalid_scope", f"not granted: {' '.join(sorted(extra))}")
        return self._issue_access_token(grant, requested)


def can_write_calendar(server: AuthorizationServer, access_token: str) -> bool:
    """What the calendar API checks before allowing an edit."""
    access = server.access_tokens.get(access_token)
    if access is None or access.expires_at <= server.clock():
        return False
    return "calendar.write" in access.scopes
