"""Detect password spraying that per-account and per-IP limits cannot see.

A botnet tried a few common passwords ("Winter2026!", "Password1"...) once each
against thousands of accounts, every attempt from a different IP. No account
and no IP ever reached its failure limit, so the old login let the spray run
and every account using one of those passwords was taken over. This module
adds a third counter, keyed by a keyed-HMAC fingerprint of the attempted
password: when one password fails against many distinct accounts within a
window, any login using that password needs a step-up check (CAPTCHA or MFA)
and an alert is raised. The password itself is never stored.
"""
from __future__ import annotations

import hashlib
import hmac
import random
import secrets
from dataclasses import dataclass, field
from typing import Callable

PER_ACCOUNT_FAILURE_LIMIT = 5        # failures per account per window
PER_IP_FAILURE_LIMIT = 10            # failures per client IP per window
WINDOW_SECONDS = 60 * 60
SPRAY_DISTINCT_ACCOUNTS = 20         # one password failing on this many accounts = spray
FINGERPRINT_PREFIX_IN_ALERT = 8      # enough to correlate alerts, useless to crack

SUCCESS = "success"
FAILED = "failed"
BLOCKED = "blocked"
STEP_UP_REQUIRED = "step_up_required"


class AccountStore:
    """Usernames with salted password hashes.

    A fast hash keeps the simulation quick; a real system uses a slow one
    (scrypt, argon2), which does not change the spraying problem.
    """

    def __init__(self) -> None:
        self._records: dict[str, tuple[bytes, bytes]] = {}

    def add(self, username: str, password: str) -> None:
        """Store a salted hash of the password for this user."""
        salt = secrets.token_bytes(16)
        self._records[username] = (salt, self._hash(salt, password))

    def check(self, username: str, password: str) -> bool:
        """True if the password is right for this existing user."""
        record = self._records.get(username)
        if record is None:
            return False
        salt, expected = record
        return hmac.compare_digest(expected, self._hash(salt, password))

    @staticmethod
    def _hash(salt: bytes, password: str) -> bytes:
        """Salted SHA-256 of the password."""
        return hashlib.sha256(salt + password.encode("utf-8")).digest()


class SlidingWindowCounter:
    """Counts events per key within the last WINDOW_SECONDS."""

    def __init__(self, window_seconds: float = WINDOW_SECONDS) -> None:
        self.window_seconds = window_seconds
        self._times: dict[str, list[float]] = {}

    def record(self, key: str, now: float) -> None:
        """Remember one event for this key at time `now`."""
        self._times.setdefault(key, []).append(now)

    def count(self, key: str, now: float) -> int:
        """Events for this key still inside the window."""
        recent = [t for t in self._times.get(key, []) if now - t < self.window_seconds]
        self._times[key] = recent
        return len(recent)


@dataclass
class LoginLimits:
    """The original defences: failure counters per account and per IP."""
    per_account: SlidingWindowCounter = field(default_factory=SlidingWindowCounter)
    per_ip: SlidingWindowCounter = field(default_factory=SlidingWindowCounter)

    def is_blocked(self, username: str, ip: str, now: float) -> bool:
        """True if this account or this IP has failed too often recently."""
        if self.per_account.count(username, now) >= PER_ACCOUNT_FAILURE_LIMIT:
            return True
        return self.per_ip.count(ip, now) >= PER_IP_FAILURE_LIMIT

    def record_failure(self, username: str, ip: str, now: float) -> None:
        """Count one failed login against both the account and the IP."""
        self.per_account.record(username, now)
        self.per_ip.record(ip, now)


def naive_login(store: AccountStore, limits: LoginLimits,
                username: str, password: str, ip: str, now: float) -> str:
    """The original login: only per-account and per-IP limits."""
    if limits.is_blocked(username, ip, now):
        return BLOCKED
    if store.check(username, password):
        return SUCCESS
    limits.record_failure(username, ip, now)
    return FAILED


class PasswordSprayGuard:
    """Tracks which distinct accounts each password fingerprint failed on."""

    def __init__(self, secret: bytes, window_seconds: float = WINDOW_SECONDS,
                 distinct_accounts: int = SPRAY_DISTINCT_ACCOUNTS) -> None:
        self._secret = secret
        self.window_seconds = window_seconds
        self.distinct_accounts = distinct_accounts
        # fingerprint -> {username: time of its latest failure}
        self._failures: dict[str, dict[str, float]] = {}
        self.alerts: list[str] = []
        self._alerted: set[str] = set()

    def fingerprint(self, password: str) -> str:
        """Keyed HMAC of the password.

        The server secret means a leaked counter table cannot be brute-forced
        offline the way a plain hash of common passwords could.
        """
        return hmac.new(self._secret, password.encode("utf-8"), hashlib.sha256).hexdigest()

    def record_failure(self, fingerprint: str, username: str, now: float) -> None:
        """Note that this password failed for this account; alert once if it is a spray."""
        self._failures.setdefault(fingerprint, {})[username] = now
        if self.is_sprayed(fingerprint, now) and fingerprint not in self._alerted:
            self._alerted.add(fingerprint)
            accounts = len(self._failures[fingerprint])
            self.alerts.append(f"password spray: fingerprint "
                               f"{fingerprint[:FINGERPRINT_PREFIX_IN_ALERT]} failed on "
                               f"{accounts} accounts in {self.window_seconds:.0f}s")

    def is_sprayed(self, fingerprint: str, now: float) -> bool:
        """True if this password failed on many distinct accounts recently."""
        accounts = self._failures.get(fingerprint, {})
        recent = {user: t for user, t in accounts.items() if now - t < self.window_seconds}
        if recent:
            self._failures[fingerprint] = recent
        else:
            self._failures.pop(fingerprint, None)
        return len(recent) >= self.distinct_accounts


def protected_login(store: AccountStore, limits: LoginLimits, guard: PasswordSprayGuard,
                    username: str, password: str, ip: str, now: float) -> str:
    """Login with the original limits plus the password-spray guard."""
    if limits.is_blocked(username, ip, now):
        return BLOCKED
    fingerprint = guard.fingerprint(password)
    # Checked before the password, and returned whether the password is right
    # or wrong, so the attacker cannot learn which accounts it would open.
    if guard.is_sprayed(fingerprint, now):
        return STEP_UP_REQUIRED
    if store.check(username, password):
        return SUCCESS
    limits.record_failure(username, ip, now)
    guard.record_failure(fingerprint, username, now)
    return FAILED


SPRAYED_PASSWORDS = ["Winter2026!", "Password1", "Welcome123"]
ACCOUNT_COUNT = 2000
COMMON_PASSWORD_SHARE = 0.02         # share of users whose password is on the spray list
SECONDS_BETWEEN_ATTEMPTS = 1.0


def build_accounts(seed: int) -> tuple[AccountStore, list[str], set[str]]:
    """Accounts where about 2% use a sprayed password; returns (store, usernames, weak users)."""
    rng = random.Random(seed)
    store = AccountStore()
    usernames = [f"user{number:05d}@example.test" for number in range(ACCOUNT_COUNT)]
    weak_users = set()
    for username in usernames:
        if rng.random() < COMMON_PASSWORD_SHARE:
            store.add(username, rng.choice(SPRAYED_PASSWORDS))
            weak_users.add(username)
        else:
            store.add(username, secrets.token_urlsafe(12))
    return store, usernames, weak_users


def spray_attempts(usernames: list[str]) -> list[tuple[str, str, str]]:
    """The botnet's plan: each password once against every account, a new IP every 2 tries."""
    attempts = []
    for password in SPRAYED_PASSWORDS:
        for username in usernames:
            ip = f"198.18.{len(attempts) // 2 // 256 % 256}.{len(attempts) // 2 % 256}"
            attempts.append((username, password, ip))
    return attempts


def count_takeovers(login: Callable[[str, str, str, float], str], usernames: list[str]) -> dict[str, int]:
    """Run the spray through a login function; count each outcome and the accounts opened."""
    outcomes = {SUCCESS: 0, FAILED: 0, BLOCKED: 0, STEP_UP_REQUIRED: 0}
    taken_over = set()
    now = 0.0
    for username, password, ip in spray_attempts(usernames):
        outcome = login(username, password, ip, now)
        outcomes[outcome] += 1
        if outcome == SUCCESS:
            taken_over.add(username)
        now += SECONDS_BETWEEN_ATTEMPTS
    outcomes["accounts_taken_over"] = len(taken_over)
    return outcomes
