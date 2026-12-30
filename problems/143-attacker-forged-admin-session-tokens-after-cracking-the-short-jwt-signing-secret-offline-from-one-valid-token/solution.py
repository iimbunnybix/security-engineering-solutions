"""Refuse to start with an HMAC signing secret that can be guessed offline.

Session tokens were HS256 JWTs signed with a secret from configuration, and
production ran with a short, human-chosen value. Anyone with ONE valid token
(their own) can test guesses offline at full speed: compute the HMAC with a
candidate and compare it with the signature. Once a guess matches they can
sign any claims, such as ``"role": "admin"``.

The fix only accepts a key that is at least 32 bytes of real randomness
(base64url encoded, as ``generate_signing_key`` makes it) and fails at
startup otherwise, so a weak or default secret can never reach production.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets

# RFC 7518 section 3.2: an HS256 key must be at least as long as the hash
# output, 256 bits.
MIN_KEY_BYTES = 32
# Random 32-byte keys essentially always have far more distinct byte values;
# this catches keys like 32 copies of one byte.
MIN_DISTINCT_BYTES = 16
HEADER = {"alg": "HS256", "typ": "JWT"}


class WeakSigningKey(ValueError):
    """The configured signing key could be guessed or is malformed."""


class InvalidToken(ValueError):
    """Signature, format or algorithm check failed."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(text: str) -> bytes:
    """Decode base64url with or without '=' padding; raises ValueError if invalid."""
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True)
    except binascii.Error as error:
        raise ValueError(str(error)) from error


def sign_token(claims: dict, key: bytes) -> str:
    """Compact HS256 JWT: header.payload.signature."""
    signing_input = (b64url_encode(json.dumps(HEADER, separators=(",", ":")).encode()) + "."
                     + b64url_encode(json.dumps(claims, separators=(",", ":")).encode()))
    signature = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    return signing_input + "." + b64url_encode(signature)


def verify_token(token: str, key: bytes) -> dict:
    """Return the claims if the token was signed with ``key`` using HS256."""
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidToken("token must have three parts")
    try:
        header = json.loads(b64url_decode(parts[0]))
        signature = b64url_decode(parts[2])
    except ValueError as error:
        raise InvalidToken("malformed token") from error
    if header.get("alg") != "HS256":
        raise InvalidToken("only HS256 is accepted")
    expected = hmac.new(key, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise InvalidToken("bad signature")
    return json.loads(b64url_decode(parts[1]))


def naive_load_signing_key(configured: str) -> bytes:
    """Original: whatever string is configured becomes the key."""
    return configured.encode()


def crack_secret(token: str, candidates: list[str]) -> str | None:
    """What an attacker does offline with one token: try guesses until one verifies."""
    for candidate in candidates:
        try:
            verify_token(token, candidate.encode())
        except InvalidToken:
            continue
        return candidate
    return None


def generate_signing_key() -> str:
    """A new key for configuration: 32 random bytes, base64url encoded."""
    return b64url_encode(secrets.token_bytes(MIN_KEY_BYTES))


def load_signing_key(configured: str) -> bytes:
    """Fix: accept only a base64url key of 32+ random-looking bytes, else fail startup."""
    try:
        key = b64url_decode(configured.strip())
    except ValueError as error:
        raise WeakSigningKey("signing key must be base64url from generate_signing_key()") from error
    if len(key) < MIN_KEY_BYTES:
        raise WeakSigningKey(f"signing key is {len(key)} bytes; need at least {MIN_KEY_BYTES}")
    if len(set(key)) < MIN_DISTINCT_BYTES:
        raise WeakSigningKey("signing key bytes are not random")
    return key
