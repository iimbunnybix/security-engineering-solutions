"""Reject access tokens whose time claims are not plausible, not just expired ones.

A rewritten login service set the JWT "exp" claim from a millisecond clock
(Date.now() in JavaScript) instead of seconds. The API compared exp with the
current time in seconds, so a "15-minute" token was valid until the year
59009, and a token stolen from a laptop kept working for months. The fixed
issuer writes seconds, and the fixed verifier requires numeric iat and exp,
refuses tokens issued in the future, and refuses any token whose lifetime is
longer than the maximum this system ever issues.
"""
from __future__ import annotations

from typing import Any

ACCESS_TOKEN_LIFETIME_SECONDS = 15 * 60
# No token in this system may live longer than this, whatever it claims.
MAX_TOKEN_LIFETIME_SECONDS = 60 * 60
# Allowed clock difference between the issuer and this server.
CLOCK_LEEWAY_SECONDS = 60
MILLISECONDS_PER_SECOND = 1000

Claims = dict[str, Any]


class InvalidToken(Exception):
    """The token must be refused (HTTP 401)."""


def naive_issue(subject: str, now_milliseconds: int) -> Claims:
    """New login service: copied a millisecond clock straight into the claims."""
    expires = now_milliseconds + ACCESS_TOKEN_LIFETIME_SECONDS * MILLISECONDS_PER_SECOND
    return {"sub": subject, "iat": now_milliseconds, "exp": expires}


def naive_is_valid(claims: Claims, now_seconds: float) -> bool:
    """Original verifier: only checks that exp is in the future."""
    return claims["exp"] > now_seconds


def issue(subject: str, now_seconds: float) -> Claims:
    """Fixed issuer: JWT NumericDate is whole seconds since the epoch (RFC 7519)."""
    issued_at = int(now_seconds)
    return {"sub": subject, "iat": issued_at, "exp": issued_at + ACCESS_TOKEN_LIFETIME_SECONDS}


def numeric_claim(claims: Claims, name: str) -> float:
    """Return a required numeric claim; bools and strings are refused."""
    value = claims.get(name)
    # bool is a subclass of int in Python, so check it first.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidToken(f"claim {name!r} must be a number of seconds")
    return float(value)


def check_time_claims(claims: Claims, now_seconds: float) -> None:
    """Raise InvalidToken unless iat and exp describe a plausible, current token."""
    issued_at = numeric_claim(claims, "iat")
    expires_at = numeric_claim(claims, "exp")
    if issued_at > now_seconds + CLOCK_LEEWAY_SECONDS:
        # A millisecond iat lands tens of thousands of years in the future.
        raise InvalidToken("token issued in the future")
    if expires_at <= issued_at:
        raise InvalidToken("token expires before it was issued")
    if expires_at - issued_at > MAX_TOKEN_LIFETIME_SECONDS:
        raise InvalidToken("token lifetime is longer than this system allows")
    if now_seconds >= expires_at + CLOCK_LEEWAY_SECONDS:
        raise InvalidToken("token expired")


def is_valid(claims: Claims, now_seconds: float) -> bool:
    """Fixed verifier (signature already checked): True if the time claims pass."""
    try:
        check_time_claims(claims, now_seconds)
    except InvalidToken:
        return False
    return True
