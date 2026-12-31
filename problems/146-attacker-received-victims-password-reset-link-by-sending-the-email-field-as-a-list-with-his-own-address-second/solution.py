"""Send password reset links only to the address stored on the account.

The reset endpoint took ``email`` from a JSON body. The front end always sent
a string, but the handler also accepted a list "to support teams": it found
the account by the first address and mailed the link to every address in the
request. Sending ``{"email": ["victim@shop.example", "attacker@evil.example"]}``
put a valid reset link for the victim's account in the attacker's inbox.
(GitLab's CVE-2023-7028 was this class of bug.)

The fix rejects anything but a single string, looks the account up by its
normalised address, and mails the link to the address on record, never to
an address taken from the request.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

RESET_TOKEN_BYTES = 32
GENERIC_RESPONSE = "If that address has an account, we sent a reset link."


class BadRequest(ValueError):
    """The request body does not have the documented shape."""


@dataclass
class Account:
    user_id: str
    email: str


@dataclass
class FakeMailer:
    """Records every email instead of sending it."""

    sent: list[tuple[str, str]] = field(default_factory=list)  # (to, reset token)

    def send_reset(self, to_address: str, token: str) -> None:
        self.sent.append((to_address, token))

    def tokens_sent_to(self, address: str) -> list[str]:
        return [token for to, token in self.sent if to == address]


@dataclass
class ResetService:
    accounts: list[Account]
    mailer: FakeMailer
    token_hashes: dict[str, str] = field(default_factory=dict)  # sha256(token) -> user_id

    def find_by_email(self, address: str) -> Account | None:
        wanted = normalise_email(address)
        for account in self.accounts:
            if normalise_email(account.email) == wanted:
                return account
        return None

    def issue_token(self, account: Account) -> str:
        """New random token; only its hash is stored."""
        token = secrets.token_urlsafe(RESET_TOKEN_BYTES)
        self.token_hashes[hashlib.sha256(token.encode()).hexdigest()] = account.user_id
        return token

    def user_for_token(self, token: str) -> str | None:
        return self.token_hashes.get(hashlib.sha256(token.encode()).hexdigest())


def normalise_email(address: str) -> str:
    return address.strip().lower()


def naive_request_reset(service: ResetService, body: dict) -> str:
    """Original handler: accepts a string or a list and mails every address given."""
    addresses = body["email"]
    if isinstance(addresses, str):
        addresses = [addresses]
    account = service.find_by_email(addresses[0])
    if account is not None:
        token = service.issue_token(account)
        # Bug: the link goes to whatever addresses the caller listed.
        for address in addresses:
            service.mailer.send_reset(address, token)
    return GENERIC_RESPONSE


def read_single_email(body: dict) -> str:
    """The documented shape is {"email": "<one address>"}; refuse anything else."""
    address = body.get("email")
    if not isinstance(address, str) or not address.strip():
        raise BadRequest("email must be a single address")
    return address


def request_reset(service: ResetService, body: dict) -> str:
    """Fixed handler: one address in, link sent only to the address on record."""
    address = read_single_email(body)
    account = service.find_by_email(address)
    if account is not None:
        token = service.issue_token(account)
        # The stored address is the only one proven to belong to the account owner.
        service.mailer.send_reset(account.email, token)
    # Same answer whether or not the account exists, so this cannot enumerate users.
    return GENERIC_RESPONSE
