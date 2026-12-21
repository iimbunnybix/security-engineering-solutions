"""The size of a compressed page revealed the secret form token inside it.

A search page repeats the search text and also contains the visitor's secret
CSRF token. Compression replaces repeated text with a short reference, so the
page gets slightly smaller when the search text contains a correct guess of
the token. Somebody who can trigger searches and see response sizes on the
network can guess the token one character at a time, even over HTTPS. This
version writes the token differently in every response, so there is no fixed
text to guess.
"""
from __future__ import annotations

import hmac
import secrets
import zlib
from typing import Callable

TOKEN_BYTES = 16
HEX_DIGITS = "0123456789abcdef"
# The HTML just before the token is the same for everybody, so it is public.
TOKEN_FIELD_START = 'name="csrf_token" value="'
# Text that appears nowhere else in the page; see guess_score.
FILLER = "{}" * 8

# (search text, secret token) -> compressed response body
PageRenderer = Callable[[str, bytes], bytes]
RandomBytes = Callable[[int], bytes]


def _compressed_page(search_text: str, token_text: str) -> bytes:
    """The search results page as it travels over the network (inside TLS)."""
    html = (
        f"<html><body><h1>Results</h1><p>You searched for: {search_text}</p>"
        f'<form method="post"><input type="hidden" {TOKEN_FIELD_START}{token_text}">'
        "<button>Save</button></form></body></html>"
    )
    return zlib.compress(html.encode())


def naive_render(search_text: str, token: bytes) -> bytes:
    """Original: the same token text in every response of a session."""
    return _compressed_page(search_text, token.hex())


def _xor(first: bytes, second: bytes) -> bytes:
    """Combine two equally long byte strings; doing it twice undoes it."""
    return bytes(left ^ right for left, right in zip(first, second))


def mask_token(token: bytes, random_bytes: RandomBytes = secrets.token_bytes) -> str:
    """Hide the token behind a new random mask and send the mask along.

    The result looks random each time, but the server can undo it.
    """
    mask = random_bytes(TOKEN_BYTES)
    return (mask + _xor(mask, token)).hex()


def render(search_text: str, token: bytes,
           random_bytes: RandomBytes = secrets.token_bytes) -> bytes:
    """Fixed: the token text is different in every response."""
    return _compressed_page(search_text, mask_token(token, random_bytes))


def is_valid_token(submitted_text: str, token: bytes) -> bool:
    """Undo the mask of a submitted form token and compare it with the real one."""
    try:
        submitted = bytes.fromhex(submitted_text)
    except ValueError:
        return False
    if len(submitted) != 2 * TOKEN_BYTES:
        return False
    mask, masked_token = submitted[:TOKEN_BYTES], submitted[TOKEN_BYTES:]
    return hmac.compare_digest(_xor(mask, masked_token), token)


def guess_score(render_page: PageRenderer, token: bytes, known_text: str, guess: str) -> int:
    """How much smaller the page gets when `guess` directly follows the known text.

    Both requests contain the same characters in a different order, so the
    difference comes from a longer repetition and not from the characters.
    """
    guess_next_to_known = len(render_page(known_text + guess + FILLER, token))
    guess_apart = len(render_page(known_text + FILLER + guess, token))
    return guess_apart - guess_next_to_known


def recover_token_from_sizes(render_page: PageRenderer, token: bytes) -> str:
    """Rebuild the token text using response sizes only (used by the tests).

    `token` stands for the visitor's session: it is passed to the page and
    never looked at here.
    """
    recovered = ""
    for _ in range(2 * TOKEN_BYTES):
        best_digit = HEX_DIGITS[0]
        best_score = None
        for digit in HEX_DIGITS:
            score = guess_score(render_page, token, TOKEN_FIELD_START + recovered, digit)
            if best_score is None or score > best_score:
                best_digit, best_score = digit, score
        recovered += best_digit
    return recovered
