"""Normalize passwords to one Unicode form before hashing them.

"é" can be sent as one code point (U+00E9, NFC) or as "e" plus a combining
accent (U+0065 U+0301, NFD). They look identical, but they are different
bytes, so they hash differently. Users who set a password on a device that
sent one form could not log in from a device that sent the other. This
module keeps the original byte-for-byte hashing for comparison and fixes it
by applying NFKC normalization (what NIST SP 800-63B recommends) before
hashing, with an upgrade path for hashes stored before the fix.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata
from dataclasses import dataclass

PBKDF2_ITERATIONS = 600_000
SALT_BYTES = 16
NORMALIZATION_FORM = "NFKC"
# Forms a legacy (un-normalized) password may have been typed in at signup.
LEGACY_CANDIDATE_FORMS = ("NFC", "NFD")


@dataclass
class PasswordRecord:
    salt: bytes
    password_hash: bytes
    normalized: bool   # False for hashes created before the fix


def hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    """PBKDF2-HMAC-SHA256 over the UTF-8 bytes of exactly the string given."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def normalize_password(password: str) -> str:
    """NFKC: compose accents and fold compatibility characters to one spelling."""
    return unicodedata.normalize(NORMALIZATION_FORM, password)


class OriginalPasswordStore:
    """Original behaviour: hash whatever code points the client happened to send."""

    def __init__(self, iterations: int = PBKDF2_ITERATIONS) -> None:
        self.iterations = iterations
        self.records: dict[str, PasswordRecord] = {}

    def set_password(self, username: str, password: str) -> None:
        salt = os.urandom(SALT_BYTES)
        self.records[username] = PasswordRecord(salt, hash_password(password, salt, self.iterations),
                                                normalized=False)

    def verify(self, username: str, password: str) -> bool:
        record = self.records.get(username)
        if record is None:
            return False
        attempt = hash_password(password, record.salt, self.iterations)
        return hmac.compare_digest(attempt, record.password_hash)


class PasswordStore(OriginalPasswordStore):
    """Fixed behaviour: normalize first, and upgrade legacy hashes on login."""

    def set_password(self, username: str, password: str) -> None:
        salt = os.urandom(SALT_BYTES)
        password_hash = hash_password(normalize_password(password), salt, self.iterations)
        self.records[username] = PasswordRecord(salt, password_hash, normalized=True)

    def verify(self, username: str, password: str) -> bool:
        record = self.records.get(username)
        if record is None:
            return False
        if record.normalized:
            return self._matches(record, normalize_password(password))
        return self._verify_legacy(username, record, password)

    def _verify_legacy(self, username: str, record: PasswordRecord, password: str) -> bool:
        """Old hashes were made from whatever form the signup device sent.

        Try the typed password as sent and in each common form; on a match,
        rehash it normalized so later logins take the fast path.
        """
        candidates = [password]
        for form in LEGACY_CANDIDATE_FORMS:
            variant = unicodedata.normalize(form, password)
            if variant not in candidates:
                candidates.append(variant)
        for candidate in candidates:
            if self._matches(record, candidate):
                self.set_password(username, password)
                return True
        return False

    def _matches(self, record: PasswordRecord, password: str) -> bool:
        attempt = hash_password(password, record.salt, self.iterations)
        # Constant-time comparison so response time does not leak hash prefixes.
        return hmac.compare_digest(attempt, record.password_hash)


def composed(text: str) -> str:
    """How many phone keyboards send accented letters (NFC)."""
    return unicodedata.normalize("NFC", text)


def decomposed(text: str) -> str:
    """How some other keyboards and input methods send them (NFD)."""
    return unicodedata.normalize("NFD", text)
