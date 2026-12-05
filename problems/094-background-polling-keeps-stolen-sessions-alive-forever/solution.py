"""Background polling keeps sessions alive forever, so a stolen cookie never expires.

Sessions had a 30-minute sliding idle timeout: every authenticated request
pushed the expiry forward. The single-page app polls /api/notifications every
60 seconds, so an open tab (or an attacker replaying a stolen cookie with a
script) refreshed the session forever, and nothing capped its total age.

The fix separates two clocks. An absolute lifetime, counted from login, ends
every session after MAX_SESSION_AGE whatever happens. The idle timer is only
extended by user-initiated requests; background requests (a known list of
polling endpoints, or the X-Background-Request header the app sets) are
allowed while the session is valid but never extend it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

SECONDS_PER_MINUTE = 60
SECONDS_PER_HOUR = 60 * SECONDS_PER_MINUTE
IDLE_TIMEOUT_SECONDS = 30 * SECONDS_PER_MINUTE
MAX_SESSION_AGE_SECONDS = 12 * SECONDS_PER_HOUR

# Endpoints the app calls on a timer, never because a person clicked.
BACKGROUND_PATHS = frozenset({"/api/notifications", "/api/presence", "/api/unread-count"})
BACKGROUND_HEADER = "X-Background-Request"

Clock = Callable[[], float]


@dataclass
class Request:
    """The parts of an HTTP request this module needs."""
    session_id: str
    path: str
    headers: dict[str, str]


@dataclass
class Session:
    """Server-side session state."""
    user_id: str
    created_at: float
    last_active_at: float


class FakeClock:
    """Test clock that only moves when told to."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        """Move time forward."""
        self.now += seconds


# ---------------------------------------------------------------- original
class NaiveSessionStore:
    """ORIGINAL: sliding idle timeout refreshed by every request, no max age."""

    def __init__(self, clock: Clock, idle_timeout: float = IDLE_TIMEOUT_SECONDS) -> None:
        self._clock = clock
        self._idle_timeout = idle_timeout
        self._sessions: dict[str, Session] = {}

    def login(self, session_id: str, user_id: str) -> None:
        """Create a session."""
        now = self._clock()
        self._sessions[session_id] = Session(user_id, now, now)

    def authenticate(self, request: Request) -> str | None:
        """Return the user id, extending the session on every request."""
        session = self._sessions.get(request.session_id)
        if session is None:
            return None
        now = self._clock()
        if now - session.last_active_at >= self._idle_timeout:
            del self._sessions[request.session_id]
            return None
        session.last_active_at = now
        return session.user_id


# --------------------------------------------------------------------- fix
def is_background_request(request: Request) -> bool:
    """True for timer-driven requests that must not count as user activity.

    The path list catches polls even if a client forgets the header; the
    header lets the app mark other automatic calls (e.g. autosave pings).
    """
    if request.path in BACKGROUND_PATHS:
        return True
    return request.headers.get(BACKGROUND_HEADER, "").strip() == "1"


class SessionStore:
    """FIX: absolute lifetime from login plus an idle timer only users can extend."""

    def __init__(self, clock: Clock, idle_timeout: float = IDLE_TIMEOUT_SECONDS,
                 max_age: float = MAX_SESSION_AGE_SECONDS) -> None:
        self._clock = clock
        self._idle_timeout = idle_timeout
        self._max_age = max_age
        self._sessions: dict[str, Session] = {}

    def login(self, session_id: str, user_id: str) -> None:
        """Create a session; ``created_at`` never changes afterwards."""
        now = self._clock()
        self._sessions[session_id] = Session(user_id, now, now)

    def _is_expired(self, session: Session, now: float) -> bool:
        """Expired if idle too long or older than the absolute maximum."""
        if now - session.created_at >= self._max_age:
            return True
        return now - session.last_active_at >= self._idle_timeout

    def authenticate(self, request: Request) -> str | None:
        """Return the user id for a live session, otherwise None."""
        session = self._sessions.get(request.session_id)
        if session is None:
            return None
        now = self._clock()
        if self._is_expired(session, now):
            # Delete so a later request cannot revive it.
            del self._sessions[request.session_id]
            return None
        if not is_background_request(request):
            session.last_active_at = now
        return session.user_id

    def seconds_until_expiry(self, session_id: str) -> float | None:
        """Time left before the session ends; lets the UI warn the user."""
        session = self._sessions.get(session_id)
        if session is None:
            return None
        idle_deadline = session.last_active_at + self._idle_timeout
        absolute_deadline = session.created_at + self._max_age
        return max(0.0, min(idle_deadline, absolute_deadline) - self._clock())
