"""Five wrong passwords from anyone locked the real user out for an hour.

The login service locked an *account* after 5 failures, no matter who sent
them. An attacker who knows a username (often just an email address) can
send 5 bad passwords every hour and keep that person locked out forever.
That's a denial of service needing no credentials at all.

The fix counts failures per (account, client) instead. A client is the
device cookie of a browser that has logged in successfully before, or the
IP address otherwise. A blocked client is blocked only for that account,
so the attacker's failures never block the user's own device. Heavy
failures across all clients trigger a CAPTCHA, not a lockout.
"""
from __future__ import annotations

from dataclasses import dataclass, field

MAX_FAILURES_PER_CLIENT = 5
CLIENT_BLOCK_SECONDS = 15 * 60
ACCOUNT_LOCK_SECONDS = 60 * 60
CAPTCHA_AFTER_ACCOUNT_FAILURES = 20
FAILURE_WINDOW_SECONDS = 60 * 60


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass(frozen=True)
class LoginAttempt:
    username: str
    password: str
    ip_address: str
    device_cookie: str | None = None


@dataclass
class LoginOutcome:
    success: bool
    reason: str
    captcha_required: bool = False
    device_cookie: str | None = None


class NaiveLoginService:
    """Original: one failure counter and one lock per account."""

    def __init__(self, passwords: dict[str, str], clock: FakeClock) -> None:
        self.passwords = passwords
        self.clock = clock
        self.failures: dict[str, int] = {}
        self.locked_until: dict[str, float] = {}

    def login(self, attempt: LoginAttempt) -> LoginOutcome:
        if self.clock.now < self.locked_until.get(attempt.username, 0.0):
            return LoginOutcome(False, "account locked")
        if self.passwords.get(attempt.username) == attempt.password:
            self.failures[attempt.username] = 0
            return LoginOutcome(True, "ok")
        count = self.failures.get(attempt.username, 0) + 1
        self.failures[attempt.username] = count
        if count >= MAX_FAILURES_PER_CLIENT:
            self.locked_until[attempt.username] = self.clock.now + ACCOUNT_LOCK_SECONDS
            self.failures[attempt.username] = 0
        return LoginOutcome(False, "wrong password")


@dataclass
class _ClientState:
    failures: int = 0
    blocked_until: float = 0.0


@dataclass
class _AccountState:
    clients: dict[str, _ClientState] = field(default_factory=dict)
    recent_failure_times: list[float] = field(default_factory=list)
    trusted_devices: set[str] = field(default_factory=set)


class LoginService:
    """Fixed: failures are counted per (account, client)."""

    def __init__(self, passwords: dict[str, str], clock: FakeClock) -> None:
        self.passwords = passwords
        self.clock = clock
        self.accounts: dict[str, _AccountState] = {}
        self._issued_devices = 0

    def login(self, attempt: LoginAttempt, captcha_solved: bool = False) -> LoginOutcome:
        """Check the password, applying only this client's block."""
        account = self.accounts.setdefault(attempt.username, _AccountState())
        client = account.clients.setdefault(self._client_key(account, attempt), _ClientState())
        if self.clock.now < client.blocked_until:
            return LoginOutcome(False, "too many attempts from this client")
        captcha_required = self._captcha_required(account)
        if captcha_required and not captcha_solved:
            return LoginOutcome(False, "captcha required", captcha_required=True)
        if self.passwords.get(attempt.username) == attempt.password:
            client.failures = 0
            return LoginOutcome(True, "ok", device_cookie=self._trust_device(account, attempt))
        self._record_failure(account, client)
        return LoginOutcome(False, "wrong password", captcha_required=captcha_required)

    def _client_key(self, account: _AccountState, attempt: LoginAttempt) -> str:
        """A known device gets its own budget; everyone else is keyed by IP."""
        # WHY: only cookies we issued after a correct password count. A
        # made-up cookie value falls back to the IP like any stranger.
        if attempt.device_cookie in account.trusted_devices:
            return f"device:{attempt.device_cookie}"
        return f"ip:{attempt.ip_address}"

    def _record_failure(self, account: _AccountState, client: _ClientState) -> None:
        """Count a failure for this client and for the account-wide window."""
        client.failures += 1
        if client.failures >= MAX_FAILURES_PER_CLIENT:
            client.blocked_until = self.clock.now + CLIENT_BLOCK_SECONDS
            client.failures = 0
        account.recent_failure_times.append(self.clock.now)

    def _captcha_required(self, account: _AccountState) -> bool:
        """Many failures from many clients: slow bots down, don't lock the user."""
        window_start = self.clock.now - FAILURE_WINDOW_SECONDS
        recent = [moment for moment in account.recent_failure_times if moment > window_start]
        account.recent_failure_times = recent
        return len(recent) >= CAPTCHA_AFTER_ACCOUNT_FAILURES

    def _trust_device(self, account: _AccountState, attempt: LoginAttempt) -> str:
        """Return the device cookie for this browser, issuing one if needed."""
        if attempt.device_cookie in account.trusted_devices:
            return attempt.device_cookie
        self._issued_devices += 1
        # WHY: a real service would use secrets.token_urlsafe(); a counter keeps
        # the tests deterministic and the idea visible.
        cookie = f"device-{self._issued_devices}"
        account.trusted_devices.add(cookie)
        return cookie
