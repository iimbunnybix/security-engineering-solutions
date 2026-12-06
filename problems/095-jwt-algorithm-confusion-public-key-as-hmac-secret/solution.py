"""JWT algorithm confusion: the public RSA key accepted as an HMAC secret.

The orders API verified login tokens with a helper that read the algorithm
from the token's own header. Tokens are normally RS256 (signed with a
private key, checked with the public key published at /.well-known/jwks).
An attacker changed the header to HS256 and signed the token with HMAC using
the *public key text* as the secret; the helper happily ran HMAC with the
same key text and accepted the forged admin token.

The fix binds the algorithm to the key on the server side. Each verification
key carries the one algorithm it may be used with, and a token whose header
names a different algorithm is rejected before any signature check.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
from dataclasses import dataclass

PRIME_BITS = 256            # demo size: fast to generate, NOT safe for production
PUBLIC_EXPONENT = 65537
MILLER_RABIN_ROUNDS = 20
SMALL_PRIMES = (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


class InvalidToken(Exception):
    """The token is malformed, uses the wrong algorithm, or has a bad signature."""


# ------------------------------------------------------------ tiny RSA helper
def _is_probable_prime(candidate: int, rng: random.Random) -> bool:
    """Miller-Rabin primality test."""
    for small in SMALL_PRIMES:
        if candidate % small == 0:
            return candidate == small
    odd_part, twos = candidate - 1, 0
    while odd_part % 2 == 0:
        odd_part //= 2
        twos += 1
    for _round in range(MILLER_RABIN_ROUNDS):
        witness = pow(rng.randrange(2, candidate - 1), odd_part, candidate)
        if witness in (1, candidate - 1):
            continue
        for _square in range(twos - 1):
            witness = pow(witness, 2, candidate)
            if witness == candidate - 1:
                break
        else:
            return False
    return True


def _random_prime(rng: random.Random) -> int:
    """Random prime with the top bit set so the modulus has the full size."""
    while True:
        candidate = rng.getrandbits(PRIME_BITS) | (1 << (PRIME_BITS - 1)) | 1
        if _is_probable_prime(candidate, rng) and (candidate - 1) % PUBLIC_EXPONENT != 0:
            return candidate


@dataclass(frozen=True)
class RsaKeyPair:
    modulus: int
    private_exponent: int

    def public_key_text(self) -> str:
        """The public key as published to clients (like a PEM file)."""
        body = base64.b64encode(f"{self.modulus}:{PUBLIC_EXPONENT}".encode()).decode()
        return f"-----BEGIN DEMO PUBLIC KEY-----\n{body}\n-----END DEMO PUBLIC KEY-----\n"


def generate_keypair(seed: int) -> RsaKeyPair:
    """Deterministic demo key pair (seeded so tests are repeatable)."""
    rng = random.Random(seed)
    prime_p, prime_q = _random_prime(rng), _random_prime(rng)
    phi = (prime_p - 1) * (prime_q - 1)
    return RsaKeyPair(prime_p * prime_q, pow(PUBLIC_EXPONENT, -1, phi))


def parse_public_key(text: str) -> int:
    """Return the modulus from published public key text."""
    body = text.strip().splitlines()[1]
    modulus, _exponent = base64.b64decode(body).decode().split(":")
    return int(modulus)


def _digest_as_int(message: bytes, modulus: int) -> int:
    """SHA-256 digest padded to the key size (simplified PKCS#1 v1.5)."""
    key_bytes = (modulus.bit_length() + 7) // 8
    digest = hashlib.sha256(message).digest()
    padded = b"\x00\x01" + b"\xff" * (key_bytes - len(digest) - 3) + b"\x00" + digest
    return int.from_bytes(padded, "big")


def rsa_sign(message: bytes, keys: RsaKeyPair) -> bytes:
    """Sign with the private exponent."""
    signature = pow(_digest_as_int(message, keys.modulus), keys.private_exponent, keys.modulus)
    return signature.to_bytes((keys.modulus.bit_length() + 7) // 8, "big")


def rsa_verify(message: bytes, signature: bytes, modulus: int) -> bool:
    """Check the signature with the public exponent."""
    recovered = pow(int.from_bytes(signature, "big"), PUBLIC_EXPONENT, modulus)
    return recovered == _digest_as_int(message, modulus)


# ------------------------------------------------------------ token encoding
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def encode_token(header: dict, claims: dict, sign) -> str:
    """Build header.payload.signature using the given signing function."""
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
    return f"{signing_input}.{b64url(sign(signing_input.encode()))}"


def split_token(token: str) -> tuple[dict, dict, bytes, bytes]:
    """Return (header, claims, signing_input, signature) or raise InvalidToken."""
    parts = token.split(".")
    if len(parts) != 3:
        raise InvalidToken("token must have three parts")
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
        signature = b64url_decode(parts[2])
    except ValueError as error:
        raise InvalidToken("token is not valid base64url JSON") from error
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise InvalidToken("header and claims must be JSON objects")
    return header, claims, f"{parts[0]}.{parts[1]}".encode(), signature


# ------------------------------------------------------------------ original
def naive_verify(token: str, key_text: str) -> dict:
    """ORIGINAL: trusts the algorithm named in the attacker-controlled header."""
    header, claims, signing_input, signature = split_token(token)
    if header.get("alg") == "HS256":
        # The public key text ends up as the HMAC secret: everyone knows it.
        expected = hmac.new(key_text.encode(), signing_input, hashlib.sha256).digest()
        if hmac.compare_digest(expected, signature):
            return claims
    elif header.get("alg") == "RS256":
        if rsa_verify(signing_input, signature, parse_public_key(key_text)):
            return claims
    raise InvalidToken("bad signature")


# ----------------------------------------------------------------------- fix
@dataclass(frozen=True)
class VerificationKey:
    """A key together with the ONE algorithm the server allows for it."""
    algorithm: str
    material: str


def verify_token(token: str, key: VerificationKey) -> dict:
    """FIX: the server's key decides the algorithm; the header must agree."""
    header, claims, signing_input, signature = split_token(token)
    if header.get("alg") != key.algorithm:
        raise InvalidToken(f"algorithm {header.get('alg')!r} not allowed for this key")
    if key.algorithm == "RS256":
        valid = rsa_verify(signing_input, signature, parse_public_key(key.material))
    elif key.algorithm == "HS256":
        expected = hmac.new(key.material.encode(), signing_input, hashlib.sha256).digest()
        valid = hmac.compare_digest(expected, signature)
    else:
        raise InvalidToken(f"unsupported algorithm {key.algorithm!r}")
    if not valid:
        raise InvalidToken("bad signature")
    return claims
