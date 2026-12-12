"""Login timing that does not reveal whether an email has an account.

The login handler returned "invalid email or password" straight away when the
email was unknown, but ran the slow password hash first when it was known. The
message was identical, yet the response took ~1 ms versus ~100 ms, so anyone
could test a list of emails and learn which were customers. The fix runs the
same password verification on every path: against the user's real hash, or
against a dummy hash made at startup with the same cost when there is no user
(or the user has no password).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

HASH_ITERATIONS = 1_000          # small for tests; production uses far more
SALT_BYTES = 16
SECONDS_PER_ITERATION = 0.0001   # fake cost: 1,000 iterations = 100 ms
LOGIN_FAILED = "invalid email or password"
LOGIN_OK = "ok"


class FakeClock:
    """Simulated time. Only hashing advances it, so timings are deterministic."""

    def __init__(self) -> None:
        self.now = 0.0

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass(frozen=True)
class StoredHash:
    """A salted PBKDF2 hash plus the iteration count used to make it."""
    salt: bytes
    iterations: int
    digest: bytes


@dataclass
class PasswordHasher:
    """PBKDF2-SHA256 hasher that charges its work to a fake clock."""
    clock: FakeClock
    iterations: int = HASH_ITERATIONS

    def _derive(self, password: str, salt: bytes, iterations: int) -> bytes:
        """Run PBKDF2 and record how long it would take in production."""
        self.clock.advance(iterations * SECONDS_PER_ITERATION)
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)

    def hash(self, password: str) -> StoredHash:
        """Hash a new password with a fresh random salt."""
        salt = secrets.token_bytes(SALT_BYTES)
        return StoredHash(salt, self.iterations, self._derive(password, salt, self.iterations))

    def verify(self, password: str, stored: StoredHash) -> bool:
        """Check a password, comparing digests in constant time."""
        candidate = self._derive(password, stored.salt, stored.iterations)
        return hmac.compare_digest(candidate, stored.digest)


@dataclass
class UserStore:
    """Users by email. A user with password None signs in only via SSO."""
    users: dict[str, StoredHash | None] = field(default_factory=dict)

    def find(self, email: str) -> tuple[bool, StoredHash | None]:
        """Return (exists, stored hash) for a normalised email."""
        key = email.strip().lower()
        if key not in self.users:
            return False, None
        return True, self.users[key]


def naive_login(email: str, password: str, store: UserStore, hasher: PasswordHasher) -> str:
    """Original handler: same message, but skips the hash for unknown users."""
    exists, stored = store.find(email)
    if not exists or stored is None:
        # Returning here is the leak: no hash work, so a much faster reply.
        return LOGIN_FAILED
    if hasher.verify(password, stored):
        return LOGIN_OK
    return LOGIN_FAILED


@dataclass
class LoginService:
    """Fixed handler: always does exactly one full-cost password verification."""
    store: UserStore
    hasher: PasswordHasher
    dummy_hash: StoredHash = field(init=False)

    def __post_init__(self) -> None:
        # Made once at startup with the CURRENT cost, so verifying against it
        # takes as long as verifying a real, up-to-date user hash.
        self.dummy_hash = self.hasher.hash(secrets.token_urlsafe(16))

    def login(self, email: str, password: str) -> str:
        """Return LOGIN_OK or LOGIN_FAILED, taking the same time either way."""
        exists, stored = self.store.find(email)
        has_password = exists and stored is not None
        target = stored if has_password else self.dummy_hash
        password_matches = self.hasher.verify(password, target)
        # Decide only after the hash ran, so no path skips the work.
        if has_password and password_matches:
            return LOGIN_OK
        return LOGIN_FAILED


def response_time(clock: FakeClock, handler, *args) -> tuple[str, float]:
    """Run a handler and return (result, simulated seconds it took)."""
    started = clock.now
    result = handler(*args)
    return result, clock.now - started
