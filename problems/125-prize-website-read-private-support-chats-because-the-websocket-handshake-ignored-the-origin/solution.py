"""Any website could open the support chat's WebSocket as the logged-in visitor.

A browser sends the session cookie with a WebSocket handshake even when a
different website starts it, and it lets that website read the messages. The
chat server only checked the cookie, so a malicious page could read a
visitor's private chat. This version also checks the Origin header, which the
browser sets and page scripts cannot change, against a list of allowed sites.
"""
from __future__ import annotations

from dataclasses import dataclass, field

STATUS_SWITCHING_PROTOCOLS = 101
STATUS_UNAUTHORIZED = 401
STATUS_FORBIDDEN = 403

SESSION_COOKIE = "session"
# Full origins: scheme, host and (if unusual) port must all be the same.
ALLOWED_ORIGINS = frozenset({
    "https://shop.example",
    "https://support.shop.example",
})


@dataclass
class HandshakeRequest:
    """The HTTP request that asks to become a WebSocket."""

    origin: str | None
    cookies: dict[str, str] = field(default_factory=dict)


@dataclass
class HandshakeResponse:
    """The server's answer; messages are readable only after status 101."""

    status: int
    messages: list[str] = field(default_factory=list)


class ChatServer:
    """Holds sessions and private chat messages in memory."""

    def __init__(self, user_by_session: dict[str, str], messages_by_user: dict[str, list[str]]) -> None:
        self.user_by_session = user_by_session
        self.messages_by_user = messages_by_user

    def connect_with_cookie(self, request: HandshakeRequest) -> HandshakeResponse:
        """Open the chat for whoever the session cookie belongs to."""
        user = self.user_by_session.get(request.cookies.get(SESSION_COOKIE, ""))
        if user is None:
            return HandshakeResponse(STATUS_UNAUTHORIZED)
        return HandshakeResponse(STATUS_SWITCHING_PROTOCOLS, list(self.messages_by_user[user]))


def naive_accept(server: ChatServer, request: HandshakeRequest) -> HandshakeResponse:
    """Original: a valid cookie is enough, whichever site sent the visitor."""
    return server.connect_with_cookie(request)


def is_allowed_origin(origin: str | None) -> bool:
    """True only for an exact match with one of our own sites.

    A missing Origin is refused: every browser sends it on a WebSocket
    handshake. Exact comparison matters, because prefix or suffix checks would
    accept https://shop.example.evil.example or https://evilshop.example.
    """
    return origin in ALLOWED_ORIGINS


def accept(server: ChatServer, request: HandshakeRequest) -> HandshakeResponse:
    """Fixed: refuse other websites before looking at the cookie."""
    if not is_allowed_origin(request.origin):
        return HandshakeResponse(STATUS_FORBIDDEN)
    return server.connect_with_cookie(request)
