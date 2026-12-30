"""Bind "remember this device" tokens to the account that earned them.

After a successful MFA login with "remember this device" ticked, the site set
a long-lived random cookie and stored the token in one global set. Later
logins skipped MFA if the cookie's token was in the set, without checking
WHICH account it was issued to. An attacker with a victim's password logged
in with the token from his own account and was never asked for a code.

The fix stores each token's hash with its account and expiry, accepts it only
for that account, and treats tokens issued before the last password or MFA
change as revoked.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

TRUSTED_DEVICE_DAYS = 30
SECONDS_PER_DAY = 86_400
OK, MFA_REQUIRED, DENIED = "ok", "mfa_required", "denied"


@dataclass
class FakeClock:
    now: float = 0.0


@dataclass
class LoginResult:
    status: str
    device_token: str | None = None  # set when the browser should remember this device


@dataclass
class Account:
    password_hash: str
    mfa_code: str               # stands in for the authenticator app's current code
    credentials_changed_at: float = 0.0


@dataclass(frozen=True)
class TrustedDevice:
    email: str
    issued_at: float
    expires_at: float


def hash_value(value: str) -> str:
    """Store only hashes (real code: a slow password hash for passwords)."""
    return hashlib.sha256(value.encode()).hexdigest()


class AccountStore:
    """Users, their passwords and their MFA codes."""

    def __init__(self, clock: FakeClock) -> None:
        self.clock = clock
        self.accounts: dict[str, Account] = {}

    def add(self, email: str, password: str, mfa_code: str) -> None:
        self.accounts[email] = Account(hash_value(password), mfa_code)

    def password_ok(self, email: str, password: str) -> bool:
        account = self.accounts.get(email)
        return account is not None and hmac.compare_digest(account.password_hash, hash_value(password))

    def mfa_ok(self, email: str, code: str | None) -> bool:
        return code is not None and hmac.compare_digest(self.accounts[email].mfa_code, code)

    def change_password(self, email: str, new_password: str) -> None:
        """Password resets and MFA resets record when credentials changed."""
        account = self.accounts[email]
        account.password_hash = hash_value(new_password)
        account.credentials_changed_at = self.clock.now


class NaiveLogin:
    """Original: any token in the global set skips MFA for any account."""

    def __init__(self, store: AccountStore) -> None:
        self.store = store
        self.trusted_tokens: set[str] = set()

    def login(self, email: str, password: str, mfa_code: str | None = None,
              device_token: str | None = None, remember: bool = False) -> LoginResult:
        if not self.store.password_ok(email, password):
            return LoginResult(DENIED)
        if device_token in self.trusted_tokens:
            return LoginResult(OK)
        if not self.store.mfa_ok(email, mfa_code):
            return LoginResult(MFA_REQUIRED)
        if remember:
            token = secrets.token_urlsafe(32)
            self.trusted_tokens.add(token)
            return LoginResult(OK, token)
        return LoginResult(OK)


class TrustedDeviceLogin:
    """Fix: tokens are tied to one account, expire, and die with a credential change."""

    def __init__(self, store: AccountStore) -> None:
        self.store = store
        self.devices: dict[str, TrustedDevice] = {}  # token hash -> device record

    def login(self, email: str, password: str, mfa_code: str | None = None,
              device_token: str | None = None, remember: bool = False) -> LoginResult:
        if not self.store.password_ok(email, password):
            return LoginResult(DENIED)
        if device_token and self._device_trusted(email, device_token):
            return LoginResult(OK)
        if not self.store.mfa_ok(email, mfa_code):
            return LoginResult(MFA_REQUIRED)
        if remember:
            return LoginResult(OK, self._remember(email))
        return LoginResult(OK)

    def _remember(self, email: str) -> str:
        """Issue a token and record whose it is and until when it is valid."""
        token = secrets.token_urlsafe(32)
        now = self.store.clock.now
        expires_at = now + TRUSTED_DEVICE_DAYS * SECONDS_PER_DAY
        self.devices[hash_value(token)] = TrustedDevice(email, now, expires_at)
        return token

    def _device_trusted(self, email: str, token: str) -> bool:
        """Only this account's own, unexpired token issued after the last credential change."""
        device = self.devices.get(hash_value(token))
        if device is None or device.email != email:
            return False
        if device.expires_at <= self.store.clock.now:
            return False
        # A password reset after a compromise must also end remembered devices.
        return device.issued_at > self.store.accounts[email].credentials_changed_at
