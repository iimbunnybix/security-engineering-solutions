"""Tie every API key to the current status of the person who created it.

Offboarding deactivated the employee's account and ended her sessions, but
API authentication only checked "does a key with this hash exist and is it
not revoked?". Her personal API key was a separate record that nobody
revoked, so a script using it kept exporting customer data for months. This
module keeps that check for comparison and fixes it in two places: every
request re-checks that the key's owner is active and still in the key's
organisation, and deactivating a user revokes all of their keys.
"""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field

KEY_PREFIX = "demo_"
KEY_RANDOM_BYTES = 24


class Unauthorized(Exception):
    """The request's API key must not be accepted."""


@dataclass
class User:
    user_id: str
    org_id: str | None
    active: bool = True


@dataclass
class ApiKey:
    key_id: str
    key_hash: str
    owner_id: str
    org_id: str
    revoked: bool = False


@dataclass
class Directory:
    """Users and API keys, as the auth service sees them."""
    users: dict[str, User] = field(default_factory=dict)
    keys: dict[str, ApiKey] = field(default_factory=dict)   # by key hash

    def create_key(self, owner_id: str) -> str:
        """Create a key for a user and return the plaintext once.

        Only a hash is stored, so a database leak does not leak usable keys.
        """
        owner = self.users[owner_id]
        plaintext = KEY_PREFIX + secrets.token_urlsafe(KEY_RANDOM_BYTES)
        key_hash = hash_key(plaintext)
        self.keys[key_hash] = ApiKey(f"key-{len(self.keys) + 1}", key_hash, owner_id, owner.org_id)
        return plaintext


def hash_key(plaintext: str) -> str:
    """SHA-256 is enough here: the key is long and random, not a password."""
    return hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


def find_key(directory: Directory, plaintext: str) -> ApiKey:
    """Look up a key by the hash of what the client sent.

    A dictionary lookup on the hash is fine: timing can at most reveal
    something about a hash of the attacker's own guess, not about real keys.
    """
    key = directory.keys.get(hash_key(plaintext))
    if key is None:
        raise Unauthorized("unknown API key")
    return key


def original_authenticate(directory: Directory, plaintext: str) -> ApiKey:
    """Original check: the key exists and was not revoked. The owner is never looked at."""
    key = find_key(directory, plaintext)
    if key.revoked:
        raise Unauthorized("API key revoked")
    return key


def authenticate(directory: Directory, plaintext: str) -> ApiKey:
    """Fixed check: a key is only as valid as its owner is right now.

    Checked on every request, so a key stops working the moment its owner is
    deactivated or moved out of the organisation, even if a revocation step
    was missed.
    """
    key = original_authenticate(directory, plaintext)
    owner = directory.users.get(key.owner_id)
    if owner is None or not owner.active:
        raise Unauthorized("API key owner is not active")
    # A key acts inside the org it was created for, never the owner's new one.
    if owner.org_id != key.org_id:
        raise Unauthorized("API key owner left the organisation")
    return key


def original_deactivate_user(directory: Directory, user_id: str) -> None:
    """Original offboarding: the account is disabled, its keys are forgotten."""
    directory.users[user_id].active = False


def deactivate_user(directory: Directory, user_id: str) -> int:
    """Fixed offboarding: disable the account and revoke every key it owns.

    Returns how many keys were revoked so the offboarding log shows it.
    """
    directory.users[user_id].active = False
    revoked = 0
    for key in directory.keys.values():
        if key.owner_id == user_id and not key.revoked:
            key.revoked = True
            revoked += 1
    return revoked
