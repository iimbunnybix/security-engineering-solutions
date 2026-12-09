"""Signed download links forged with a SHA-256 length-extension attack.

The file service signed download links as sha256(secret + query). SHA-256
is a Merkle-Damgard hash: its output IS the internal state after the last
block, so anyone holding one valid link can continue hashing from that
state and append "&file=..." without knowing the secret. This module shows
the attack with a small pure-Python SHA-256 that can resume from a digest,
and fixes it with HMAC-SHA256 plus a constant-time comparison.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from urllib.parse import parse_qsl

BLOCK_BYTES = 64          # SHA-256 processes 512-bit blocks
LENGTH_FIELD_BYTES = 8    # padding ends with the message length in bits
WORD_MASK = 0xFFFFFFFF    # SHA-256 works on 32-bit words

INITIAL_STATE = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)

# Round constants from FIPS 180-4 (first 32 bits of the fractional parts
# of the cube roots of the first 64 primes).
ROUND_CONSTANTS = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def rotate_right(word: int, bits: int) -> int:
    """32-bit right rotation."""
    return ((word >> bits) | (word << (32 - bits))) & WORD_MASK


def message_schedule(block: bytes) -> list[int]:
    """Expand one 64-byte block into the 64 words used by the rounds."""
    words = list(struct.unpack(">16I", block))
    for index in range(16, 64):
        before_15 = words[index - 15]
        before_2 = words[index - 2]
        sigma0 = rotate_right(before_15, 7) ^ rotate_right(before_15, 18) ^ (before_15 >> 3)
        sigma1 = rotate_right(before_2, 17) ^ rotate_right(before_2, 19) ^ (before_2 >> 10)
        words.append((words[index - 16] + sigma0 + words[index - 7] + sigma1) & WORD_MASK)
    return words


def compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    """Mix one block into the 8-word state (the SHA-256 compression function)."""
    a, b, c, d, e, f, g, h = state
    for index, word in enumerate(message_schedule(block)):
        sum1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)
        choose = (e & f) ^ (~e & g)
        temp1 = (h + sum1 + choose + ROUND_CONSTANTS[index] + word) & WORD_MASK
        sum0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (sum0 + majority) & WORD_MASK
        a, b, c, d, e, f, g, h = (temp1 + temp2) & WORD_MASK, a, b, c, (d + temp1) & WORD_MASK, e, f, g
    new_state = []
    for old_word, mixed_word in zip(state, (a, b, c, d, e, f, g, h)):
        new_state.append((old_word + mixed_word) & WORD_MASK)
    return tuple(new_state)


def padding_for(message_length: int) -> bytes:
    """The bytes SHA-256 appends to a message of this many bytes.

    0x80, then zeros, then the length in bits, so the total is a multiple of
    64 bytes. An attacker can compute this knowing only the LENGTH.
    """
    zero_count = (BLOCK_BYTES - LENGTH_FIELD_BYTES - 1 - message_length) % BLOCK_BYTES
    return b"\x80" + b"\x00" * zero_count + struct.pack(">Q", message_length * 8)


def sha256_resume(state: tuple[int, ...], data: bytes, bytes_already_hashed: int) -> bytes:
    """Continue a SHA-256 from ``state`` as if ``bytes_already_hashed`` came first."""
    total_length = bytes_already_hashed + len(data)
    padded = data + padding_for(total_length)
    for start in range(0, len(padded), BLOCK_BYTES):
        state = compress(state, padded[start:start + BLOCK_BYTES])
    return struct.pack(">8I", *state)


def sha256(data: bytes) -> bytes:
    """Plain SHA-256 built from the pieces above (checked against hashlib in tests)."""
    return sha256_resume(INITIAL_STATE, data, 0)


def state_from_digest(digest: bytes) -> tuple[int, ...]:
    """The digest is the final internal state: just read the 8 words back."""
    return struct.unpack(">8I", digest)


# ----- the vulnerable signer and the attack ---------------------------------

def naive_sign(secret: bytes, query: bytes) -> str:
    """ORIGINAL: sha256(secret + query). Looks fine, is forgeable."""
    return hashlib.sha256(secret + query).hexdigest()


def naive_verify(secret: bytes, query: bytes, signature: str) -> bool:
    """ORIGINAL check: recompute and compare (also not constant-time)."""
    return naive_sign(secret, query) == signature


def forge_extension(query: bytes, signature: str, secret_length: int,
                    suffix: bytes) -> tuple[bytes, str]:
    """Attacker: from one valid (query, signature), sign query+padding+suffix.

    Only the secret's LENGTH is needed; an attacker simply tries 1..64.
    """
    glue_padding = padding_for(secret_length + len(query))
    forged_query = query + glue_padding + suffix
    already_hashed = secret_length + len(query) + len(glue_padding)
    forged_digest = sha256_resume(state_from_digest(bytes.fromhex(signature)), suffix, already_hashed)
    return forged_query, forged_digest.hex()


def parse_query(query: bytes) -> dict[str, str]:
    """Parse like the file service; a later duplicate key wins."""
    text = query.decode("latin-1")
    return dict(parse_qsl(text, keep_blank_values=True))


# ----- the fix --------------------------------------------------------------

def hmac_sign(secret: bytes, query: bytes) -> str:
    """FIX: HMAC-SHA256 hashes the key twice around the message, so the
    output is not a resumable state of hash(secret + message)."""
    return hmac.new(secret, query, hashlib.sha256).hexdigest()


def hmac_verify(secret: bytes, query: bytes, signature: str) -> bool:
    """FIX: constant-time comparison so timing does not leak the signature."""
    return hmac.compare_digest(hmac_sign(secret, query), signature)
