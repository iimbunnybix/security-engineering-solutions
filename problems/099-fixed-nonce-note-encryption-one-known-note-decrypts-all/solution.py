"""Encrypt private notes without reusing a keystream, and detect tampering.

The notes service encrypted every note with a stream cipher (plaintext XOR
keystream) using one key and the SAME nonce for every note, so every note was
XORed with the same keystream. XOR of two ciphertexts then equals XOR of the
two plaintexts, and anyone who knows (or guesses) one note can decrypt every
other note up to that length. Nothing detected modified ciphertexts either.

The fix draws a fresh random nonce for every message and authenticates
nonce + ciphertext with an HMAC tag (encrypt-then-MAC), checking the tag in
constant time before decrypting.

TEACHING CONSTRUCTION ONLY: the keystream is built from HMAC-SHA256 so this
file needs only the standard library. Real systems should use AES-GCM or
ChaCha20-Poly1305 from a vetted library (e.g. `cryptography`).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

KEY_BYTES = 32
NONCE_BYTES = 16
TAG_BYTES = 32
BLOCK_BYTES = 32  # one HMAC-SHA256 output per keystream block
COUNTER_BYTES = 8
# The original code used one hard-coded nonce for every note.
FIXED_NONCE = bytes(NONCE_BYTES)
# Separate labels so the encryption and MAC keys can never be equal.
ENCRYPTION_LABEL = b"notes-encryption"
MAC_LABEL = b"notes-authentication"


class TamperedCiphertextError(ValueError):
    """The tag did not match: the message was changed or the key is wrong."""


def new_key() -> bytes:
    """A random master key, generated at runtime (never a literal)."""
    return secrets.token_bytes(KEY_BYTES)


def derive_subkey(master_key: bytes, label: bytes) -> bytes:
    """Derive an independent key for one purpose from the master key."""
    return hmac.new(master_key, label, hashlib.sha256).digest()


def keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Return `length` keystream bytes: HMAC(key, nonce || counter) blocks.

    The same (key, nonce) always gives the same keystream, which is exactly
    why a nonce must never be reused under one key.
    """
    blocks = []
    produced = 0
    counter = 0
    while produced < length:
        counter_bytes = counter.to_bytes(COUNTER_BYTES, "big")
        block = hmac.new(key, nonce + counter_bytes, hashlib.sha256).digest()
        blocks.append(block)
        produced += BLOCK_BYTES
        counter += 1
    return b"".join(blocks)[:length]


def xor_bytes(left: bytes, right: bytes) -> bytes:
    """XOR two equal-length byte strings."""
    result = bytearray()
    for index in range(len(left)):
        result.append(left[index] ^ right[index])
    return bytes(result)


def naive_encrypt(master_key: bytes, plaintext: bytes) -> bytes:
    """ORIGINAL: same nonce for every note, no integrity check."""
    stream = keystream(master_key, FIXED_NONCE, len(plaintext))
    return xor_bytes(plaintext, stream)


def naive_decrypt(master_key: bytes, ciphertext: bytes) -> bytes:
    """ORIGINAL: XOR is its own inverse, so decrypt == encrypt."""
    return naive_encrypt(master_key, ciphertext)


def recover_with_known_plaintext(known_plaintext: bytes, known_ciphertext: bytes,
                                 target_ciphertext: bytes) -> bytes:
    """The attack: with a shared keystream, P2 = C2 XOR C1 XOR P1.

    Only the bytes covered by the known note can be recovered.
    """
    usable = min(len(known_plaintext), len(known_ciphertext), len(target_ciphertext))
    recovered_keystream = xor_bytes(known_plaintext[:usable], known_ciphertext[:usable])
    return xor_bytes(target_ciphertext[:usable], recovered_keystream)


def compute_tag(mac_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """MAC over nonce AND ciphertext, so neither can be swapped or edited."""
    return hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()


def encrypt(master_key: bytes, plaintext: bytes) -> bytes:
    """FIX: random nonce per message, then encrypt-then-MAC.

    Output layout: nonce (16) || ciphertext || tag (32).
    """
    encryption_key = derive_subkey(master_key, ENCRYPTION_LABEL)
    mac_key = derive_subkey(master_key, MAC_LABEL)
    # 128 random bits: a repeat is negligible even after billions of notes.
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = xor_bytes(plaintext, keystream(encryption_key, nonce, len(plaintext)))
    return nonce + ciphertext + compute_tag(mac_key, nonce, ciphertext)


def decrypt(master_key: bytes, message: bytes) -> bytes:
    """FIX: verify the tag in constant time BEFORE decrypting anything."""
    if len(message) < NONCE_BYTES + TAG_BYTES:
        raise TamperedCiphertextError("message too short")
    nonce = message[:NONCE_BYTES]
    ciphertext = message[NONCE_BYTES:-TAG_BYTES]
    received_tag = message[-TAG_BYTES:]
    encryption_key = derive_subkey(master_key, ENCRYPTION_LABEL)
    mac_key = derive_subkey(master_key, MAC_LABEL)
    expected_tag = compute_tag(mac_key, nonce, ciphertext)
    # compare_digest takes the same time wherever the first difference is,
    # so an attacker cannot learn the tag byte by byte from response times.
    if not hmac.compare_digest(received_tag, expected_tag):
        raise TamperedCiphertextError("authentication tag mismatch")
    return xor_bytes(ciphertext, keystream(encryption_key, nonce, len(ciphertext)))


def split_message(message: bytes) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext) from an encrypted message, for tests and tools."""
    return message[:NONCE_BYTES], message[NONCE_BYTES:-TAG_BYTES]
