"""Make logout actually end a signed (stateless) session token.

The app issued signed tokens valid for 24 hours and checked only the
signature and expiry. "Log out" just told the browser to delete its cookie.
A token copied from a shared computer (or stolen by malware) kept working for
the rest of its 24 hours, even after the user logged out and changed nothing
else, because the server had no memory of the logout.

The fix keeps a small server-side revocation list of token IDs, each entry
kept only until that token would have expired anyway, plus a per-user
"tokens issued before this time are invalid" timestamp for "log out of all
devices". Verification checks both after the signature and expiry.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from typing import Callable

TOKEN_LIFETIME_SECONDS = 24 * 60 * 60


class InvalidToken(Exception):
    """The token is forged, expired or revoked."""


def encode_part(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode_part(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class TokenSigner:
    """Creates and checks HMAC-signed tokens carrying user, token id and times."""

    def __init__(self, signing_key: bytes, clock: Callable[[], float]) -> None:
        self._key = signing_key
        self._clock = clock

    def issue(self, user_id: str) -> str:
        """A token with a unique id (jti) so it can be revoked individually."""
        now = self._clock()
        claims = {"sub": user_id, "jti": secrets.token_hex(16), "iat": now,
                  "exp": now + TOKEN_LIFETIME_SECONDS}
        payload = encode_part(json.dumps(claims).encode("utf-8"))
        return payload + "." + self._sign(payload)

    def _sign(self, payload: str) -> str:
        return encode_part(hmac.new(self._key, payload.encode("ascii"), hashlib.sha256).digest())

    def verify_signature_and_expiry(self, token: str) -> dict:
        """The original check, and still the first step of the new one."""
        payload, _, signature = token.partition(".")
        # compare_digest takes the same time whatever the mismatch position.
        if not hmac.compare_digest(signature, self._sign(payload)):
            raise InvalidToken("bad signature")
        claims = json.loads(decode_part(payload))
        if self._clock() >= claims["exp"]:
            raise InvalidToken("expired")
        return claims


def naive_logout(token: str) -> None:
    """Original logout: the server does nothing; the browser drops its cookie."""
    return None


class SessionGuard:
    """Signature/expiry checks plus server-side revocation."""

    def __init__(self, signer: TokenSigner, clock: Callable[[], float]) -> None:
        self._signer = signer
        self._clock = clock
        self._revoked_until: dict[str, float] = {}   # jti -> token expiry
        self._valid_after: dict[str, float] = {}     # user -> earliest valid iat

    def verify(self, token: str) -> str:
        """Return the user id, or raise InvalidToken."""
        claims = self._signer.verify_signature_and_expiry(token)
        if claims["jti"] in self._revoked_until:
            raise InvalidToken("logged out")
        if claims["iat"] < self._valid_after.get(claims["sub"], float("-inf")):
            raise InvalidToken("logged out of all devices")
        return claims["sub"]

    def logout(self, token: str) -> None:
        """Revoke this one token until the moment it would have expired anyway."""
        claims = self._signer.verify_signature_and_expiry(token)
        self._revoked_until[claims["jti"]] = claims["exp"]

    def logout_everywhere(self, user_id: str) -> None:
        """Invalidate every token issued to the user before now."""
        self._valid_after[user_id] = self._clock()

    def prune(self) -> int:
        """Drop entries for tokens that have expired; return how many were removed."""
        now = self._clock()
        expired = [jti for jti, expires_at in self._revoked_until.items() if expires_at <= now]
        for jti in expired:
            del self._revoked_until[jti]
        return len(expired)
