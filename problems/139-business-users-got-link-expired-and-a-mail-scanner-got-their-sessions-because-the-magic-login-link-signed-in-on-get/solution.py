"""Make a magic login link survive mail scanners and never hand them a session.

Passwordless sign-in emailed a one-time link. Opening the link (an HTTP GET)
consumed the token and returned a session cookie. Corporate mail gateways and
link-preview bots fetch every link in an email to scan it, so for business
users the scanner used the token first: the real user saw "link expired",
and the session cookie had been issued to the scanner.

The fix makes GET safe: it only shows a "Continue signing in" page and changes
nothing. The token is consumed by a POST from that page, once, within its
lifetime. Scanners fetch with GET and do not submit forms.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Callable

TOKEN_LIFETIME_SECONDS = 15 * 60
TOKEN_BYTES = 32


@dataclass
class PendingLogin:
    email: str
    expires_at: float
    used: bool = False


@dataclass(frozen=True)
class Response:
    status: int
    body: str
    session_for: str | None = None   # set when a session cookie is issued


class MagicLinkService:
    """Issues one-time tokens and turns them into sessions."""

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self._pending: dict[str, PendingLogin] = {}

    def issue(self, email: str) -> str:
        """Create a token for an emailed link; unguessable, short-lived, single-use."""
        token = secrets.token_urlsafe(TOKEN_BYTES)
        self._pending[token] = PendingLogin(email, self._clock() + TOKEN_LIFETIME_SECONDS)
        return token

    def _usable(self, token: str) -> PendingLogin | None:
        """The pending login if the token exists, is unused and has not expired."""
        login = self._pending.get(token)
        if login is None or login.used or self._clock() >= login.expires_at:
            return None
        return login

    def naive_get(self, token: str) -> Response:
        """Original handler: a GET consumes the token and issues a session."""
        login = self._usable(token)
        if login is None:
            return Response(410, "This link has expired")
        login.used = True
        return Response(200, "Welcome back", session_for=login.email)

    def confirm_page(self, token: str) -> Response:
        """GET handler: show a button, change nothing (safe for scanners and previews)."""
        if self._usable(token) is None:
            return Response(410, "This link has expired")
        return Response(200, "<form method=post><button>Continue signing in</button></form>")

    def complete(self, token: str) -> Response:
        """POST handler: consume the token exactly once and issue the session."""
        login = self._usable(token)
        if login is None:
            return Response(410, "This link has expired")
        # Mark used before creating the session so a second POST cannot reuse it.
        login.used = True
        return Response(200, "Welcome back", session_for=login.email)
