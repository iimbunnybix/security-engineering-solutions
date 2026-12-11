"""Login throttle keyed on a different spelling than the account lookup.

The login endpoint locked guessing after 5 failed passwords per username.
The account lookup ignored case and surrounding spaces ("Alice@Example.com "
finds alice@example.com), but the throttle counted failures under the username
exactly as typed. Every case variant of an email is a fresh counter, so an
attacker got 5 guesses per variant: thousands of guesses against one account.

The fix computes one canonical login name and uses it for both the lookup and
the throttle, and keys the throttle by the account id when the account exists,
so no spelling of the name can reach the account without hitting the same
counter.
"""
from __future__ import annotations

import hashlib
import hmac
import itertools
from dataclasses import dataclass, field

MAX_FAILURES = 5
WINDOW_SECONDS = 15 * 60
UNKNOWN_ACCOUNT_PREFIX = "unknown:"


def canonical_login_name(typed: str) -> str:
    """The single definition of 'the same username' for the whole login flow."""
    return typed.strip().casefold()


def hash_password(password: str, salt: bytes) -> bytes:
    """Stand-in for a slow password hash (use argon2/bcrypt in production)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1_000)


@dataclass
class Account:
    account_id: int
    salt: bytes
    password_hash: bytes


@dataclass
class FailureCounter:
    """Failed attempts per key inside a sliding window (fake clock passed in)."""

    failures: dict[str, list[float]] = field(default_factory=dict)

    def recent(self, key: str, now: float) -> int:
        times = self.failures.get(key, [])
        kept = [moment for moment in times if now - moment < WINDOW_SECONDS]
        if kept:
            self.failures[key] = kept
        else:
            self.failures.pop(key, None)
        return len(kept)

    def record(self, key: str, now: float) -> None:
        self.failures.setdefault(key, []).append(now)


class LoginService:
    def __init__(self) -> None:
        self.accounts: dict[str, Account] = {}
        self.counter = FailureCounter()

    def register(self, email: str, password: str, account_id: int) -> None:
        salt = f"salt-{account_id}".encode()
        self.accounts[canonical_login_name(email)] = Account(
            account_id, salt, hash_password(password, salt))

    def _password_matches(self, account: Account | None, password: str) -> bool:
        if account is None:
            return False
        candidate = hash_password(password, account.salt)
        return hmac.compare_digest(candidate, account.password_hash)

    def naive_login(self, typed_email: str, password: str, now: float) -> str:
        """Original: throttle key is the raw input, lookup is canonical."""
        throttle_key = typed_email
        if self.counter.recent(throttle_key, now) >= MAX_FAILURES:
            return "locked"
        account = self.accounts.get(canonical_login_name(typed_email))
        if self._password_matches(account, password):
            return "ok"
        self.counter.record(throttle_key, now)
        return "bad password"

    def throttle_key(self, typed_email: str) -> str:
        """Account id if it exists, else the canonical name.

        Keying by account id means even a future second lookup path (phone,
        username) shares the same counter as email login.
        """
        canonical = canonical_login_name(typed_email)
        account = self.accounts.get(canonical)
        if account is not None:
            return f"account:{account.account_id}"
        return UNKNOWN_ACCOUNT_PREFIX + canonical

    def login(self, typed_email: str, password: str, now: float) -> str:
        """Fixed: lookup and throttle agree on who is being attacked."""
        key = self.throttle_key(typed_email)
        if self.counter.recent(key, now) >= MAX_FAILURES:
            return "locked"
        account = self.accounts.get(canonical_login_name(typed_email))
        if self._password_matches(account, password):
            return "ok"
        self.counter.record(key, now)
        return "bad password"


def case_variants(text: str, limit: int) -> list[str]:
    """Up to ``limit`` spellings of ``text`` that differ only in letter case."""
    options = []
    for character in text:
        if character.isalpha():
            options.append((character.lower(), character.upper()))
        else:
            options.append((character,))
    variants = []
    for combination in itertools.product(*options):
        variants.append("".join(combination))
        if len(variants) == limit:
            break
    return variants


def count_guesses_checked(login, email: str, guesses: list[str], variants: list[str]) -> int:
    """Run a guessing attack that rotates spelling when one gets locked.

    Returns how many passwords were actually checked against the account.
    """
    checked = 0
    variant_index = 0
    for guess in guesses:
        while variant_index < len(variants):
            result = login(variants[variant_index], guess, 0.0)
            if result != "locked":
                checked += 1
                break
            variant_index += 1
        else:
            return checked
    return checked
