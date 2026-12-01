"""Reject JWTs that have no expiry, live too long, or are not valid yet.

The internal JWT verifier only refused a token whose "exp" claim was in the
past. An old script minted service tokens with no "exp" at all, so one leaked
token kept working for months after the incident, and "nbf"/"iat" values in the
future were ignored. This module verifies HS256 tokens and then requires a
numeric "exp" and "iat", caps the lifetime (exp - iat), and checks "nbf"/"iat"
against an injectable clock with a small clock-skew leeway.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import time
from typing import Any, Optional, Protocol

MAX_TOKEN_LIFETIME_SECONDS = 60 * 60   # service tokens live at most 1 hour
CLOCK_SKEW_LEEWAY_SECONDS = 30         # tolerated difference between server clocks
EXPECTED_ALGORITHM = "HS256"


class TokenRejected(ValueError):
    """The token must not be accepted."""


class Clock(Protocol):
    """Anything that can tell the current Unix time in seconds."""

    def now(self) -> float: ...


class SystemClock:
    """The real clock, used in production."""

    def now(self) -> float:
        return time.time()


# --- encoding helpers -----------------------------------------------------
def base64url_encode(raw: bytes) -> str:
    """Base64url without padding, as JWTs use."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def base64url_decode(text: str) -> bytes:
    """Decode base64url, adding back the padding JWTs strip off."""
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def compute_signature(signing_input: str, key: bytes) -> str:
    """HMAC-SHA256 of 'header.payload', base64url encoded."""
    digest = hmac.new(key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return base64url_encode(digest)


def sign_token(claims: dict, key: bytes) -> str:
    """Create an HS256 token (used by tests and by the token service)."""
    header = base64url_encode(json.dumps({"alg": EXPECTED_ALGORITHM, "typ": "JWT"}).encode())
    payload = base64url_encode(json.dumps(claims).encode())
    signing_input = f"{header}.{payload}"
    return f"{signing_input}.{compute_signature(signing_input, key)}"


def decode_json_part(part: str) -> dict:
    """Decode one base64url JSON segment; it must be a JSON object."""
    try:
        value = json.loads(base64url_decode(part))
    except ValueError as error:  # bad base64, bad UTF-8 and bad JSON are all ValueErrors
        raise TokenRejected("malformed token segment") from error
    if not isinstance(value, dict):
        raise TokenRejected("token segment is not a JSON object")
    return value


def verify_signature(token: str, key: bytes) -> dict:
    """Check structure, algorithm and signature; return the claims.

    This part was correct in the incident and is the same for both verifiers.
    """
    if not isinstance(token, str) or token.count(".") != 2:
        raise TokenRejected("token must have three dot-separated parts")
    header_part, payload_part, signature_part = token.split(".")
    if decode_json_part(header_part).get("alg") != EXPECTED_ALGORITHM:
        raise TokenRejected("unexpected algorithm")
    expected = compute_signature(f"{header_part}.{payload_part}", key)
    # WHY: compare_digest takes the same time whatever the first wrong byte is.
    if not hmac.compare_digest(expected, signature_part):
        raise TokenRejected("bad signature")
    return decode_json_part(payload_part)


# --- original version -----------------------------------------------------
def naive_verify(token: str, key: bytes, clock: Clock) -> dict:
    """The bug: only an exp *in the past* is refused; a missing exp passes."""
    claims = verify_signature(token, key)
    if "exp" in claims and claims["exp"] < clock.now():
        raise TokenRejected("token expired")
    return claims


# --- fixed version --------------------------------------------------------
def read_time_claim(claims: dict, name: str, required: bool) -> Optional[float]:
    """Return a timestamp claim as a number, or None if optional and absent.

    Rejects strings, booleans (True is an int in Python), NaN and infinity,
    because each of them makes the time comparisons below meaningless.
    """
    if name not in claims:
        if required:
            raise TokenRejected(f'token has no "{name}" claim')
        return None
    value: Any = claims[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TokenRejected(f'"{name}" must be a number')
    # WHY: json.loads accepts NaN and Infinity; NaN compares False with everything.
    if isinstance(value, float) and not math.isfinite(value):
        raise TokenRejected(f'"{name}" must be finite')
    return value


def check_lifetime(issued_at: float, expires_at: float) -> None:
    """Refuse tokens whose exp is not after iat or that live too long."""
    lifetime = expires_at - issued_at
    if lifetime <= 0:
        raise TokenRejected("exp must be after iat")
    if lifetime > MAX_TOKEN_LIFETIME_SECONDS:
        raise TokenRejected(f"token lifetime {lifetime}s exceeds {MAX_TOKEN_LIFETIME_SECONDS}s")


def check_time_claims(claims: dict, now: float) -> None:
    """Apply exp, iat and nbf rules at time `now`, allowing small clock skew."""
    expires_at = read_time_claim(claims, "exp", required=True)
    issued_at = read_time_claim(claims, "iat", required=True)
    not_before = read_time_claim(claims, "nbf", required=False)
    check_lifetime(issued_at, expires_at)
    if now >= expires_at + CLOCK_SKEW_LEEWAY_SECONDS:
        raise TokenRejected("token expired")
    # WHY: a token "issued in the future" was minted by a broken or hostile
    # issuer; accepting it would extend its life past MAX_TOKEN_LIFETIME.
    if issued_at > now + CLOCK_SKEW_LEEWAY_SECONDS:
        raise TokenRejected("token issued in the future")
    if not_before is not None and not_before > now + CLOCK_SKEW_LEEWAY_SECONDS:
        raise TokenRejected("token not valid yet")


def verify_token(token: str, key: bytes, clock: Clock) -> dict:
    """Verify signature and time claims; return the claims if all pass."""
    claims = verify_signature(token, key)
    check_time_claims(claims, clock.now())
    return claims
