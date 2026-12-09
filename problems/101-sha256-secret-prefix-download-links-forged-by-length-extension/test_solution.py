import hashlib
import unittest

from solution import (forge_extension, hmac_sign, hmac_verify, naive_sign, naive_verify,
                      padding_for, parse_query, sha256)

LINK_QUERY = b"file=reports/q3-acme.pdf&user=1042&expires=1767225600"
ATTACK_SUFFIX = b"&file=reports/payroll-2026.xlsx"
MAX_GUESSED_SECRET_LENGTH = 64


def make_secret(length: int = 24) -> bytes:
    """A fake server secret built at runtime (never a literal key)."""
    pattern = b"test-only-key-"
    return (pattern * (length // len(pattern) + 1))[:length]


def try_every_secret_length(verify, secret: bytes, query: bytes, signature: str):
    """Attacker loop: forge for each guessed length until the server accepts."""
    for guessed_length in range(1, MAX_GUESSED_SECRET_LENGTH + 1):
        forged_query, forged_signature = forge_extension(query, signature, guessed_length, ATTACK_SUFFIX)
        if verify(secret, forged_query, forged_signature):
            return guessed_length, forged_query
    return None, None


class PureSha256MatchesHashlib(unittest.TestCase):
    def test_matches_hashlib_for_many_lengths(self):
        for length in range(0, 200):
            data = bytes(index % 251 for index in range(length))
            self.assertEqual(sha256(data), hashlib.sha256(data).digest())

    def test_padding_always_fills_whole_blocks(self):
        for length in range(0, 130):
            self.assertEqual((length + len(padding_for(length))) % 64, 0)


class ReproduceProblem(unittest.TestCase):
    def setUp(self):
        self.secret = make_secret()
        self.signature = naive_sign(self.secret, LINK_QUERY)

    def test_forged_link_with_correct_secret_length_is_accepted(self):
        forged_query, forged_signature = forge_extension(
            LINK_QUERY, self.signature, len(self.secret), ATTACK_SUFFIX)
        self.assertTrue(naive_verify(self.secret, forged_query, forged_signature))

    def test_forged_link_downloads_a_different_file(self):
        forged_query, _ = forge_extension(LINK_QUERY, self.signature, len(self.secret), ATTACK_SUFFIX)
        self.assertEqual(parse_query(forged_query)["file"], "reports/payroll-2026.xlsx")

    def test_attacker_finds_secret_length_by_trying_each_one(self):
        for secret_length in (8, 16, 32, 55, 56, 64):
            secret = make_secret(secret_length)
            signature = naive_sign(secret, LINK_QUERY)
            found_length, _ = try_every_secret_length(naive_verify, secret, LINK_QUERY, signature)
            self.assertEqual(found_length, secret_length)


class FixWithHmac(unittest.TestCase):
    def setUp(self):
        self.secret = make_secret()
        self.signature = hmac_sign(self.secret, LINK_QUERY)

    def test_genuine_link_is_accepted(self):
        self.assertTrue(hmac_verify(self.secret, LINK_QUERY, self.signature))

    def test_length_extension_fails_for_every_guessed_length(self):
        found_length, _ = try_every_secret_length(hmac_verify, self.secret, LINK_QUERY, self.signature)
        self.assertIsNone(found_length)

    def test_tampered_query_is_rejected(self):
        tampered = LINK_QUERY.replace(b"q3-acme", b"q3-other")
        self.assertFalse(hmac_verify(self.secret, tampered, self.signature))

    def test_signature_from_another_secret_is_rejected(self):
        other_signature = hmac_sign(make_secret(25), LINK_QUERY)
        self.assertFalse(hmac_verify(self.secret, LINK_QUERY, other_signature))

    def test_empty_signature_is_rejected(self):
        self.assertFalse(hmac_verify(self.secret, LINK_QUERY, ""))


if __name__ == "__main__":
    unittest.main()
