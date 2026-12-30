import itertools
import string
import unittest

from solution import (MIN_KEY_BYTES, InvalidToken, WeakSigningKey, b64url_encode, crack_secret,
                      generate_signing_key, load_signing_key, naive_load_signing_key, sign_token,
                      verify_token)

PRODUCTION_SECRET = "shop" + "2024"  # what the config actually held
COMMON_SECRETS = ["secret", "changeme", "password", "jwtsecret", "admin", "shop2023", "shop2024"]
ATTACKER_CLAIMS = {"sub": "attacker@mail.example", "role": "customer"}


def three_letter_guesses() -> list[str]:
    """Every lowercase three-letter secret: 17,576 guesses."""
    return ["".join(letters) for letters in itertools.product(string.ascii_lowercase, repeat=3)]


class ReproduceProblem(unittest.TestCase):
    def setUp(self):
        self.key = naive_load_signing_key(PRODUCTION_SECRET)
        self.attackers_own_token = sign_token(ATTACKER_CLAIMS, self.key)

    def test_secret_is_found_offline_from_one_valid_token(self):
        self.assertEqual(crack_secret(self.attackers_own_token, COMMON_SECRETS), PRODUCTION_SECRET)

    def test_cracked_secret_signs_an_admin_token_the_server_accepts(self):
        cracked = crack_secret(self.attackers_own_token, COMMON_SECRETS)
        forged = sign_token({"sub": "attacker@mail.example", "role": "admin"}, cracked.encode())
        self.assertEqual(verify_token(forged, self.key)["role"], "admin")

    def test_short_secret_falls_to_exhaustive_search(self):
        token = sign_token(ATTACKER_CLAIMS, naive_load_signing_key("kzq"))
        self.assertEqual(crack_secret(token, three_letter_guesses()), "kzq")

    def test_naive_loader_accepts_any_string(self):
        self.assertEqual(naive_load_signing_key("a"), b"a")


class FixRejectWeakKeys(unittest.TestCase):
    def test_human_chosen_secret_stops_startup(self):
        with self.assertRaises(WeakSigningKey):
            load_signing_key(PRODUCTION_SECRET)

    def test_every_common_default_is_rejected(self):
        for secret in COMMON_SECRETS:
            with self.subTest(secret=secret), self.assertRaises(WeakSigningKey):
                load_signing_key(secret)

    def test_sixteen_random_bytes_are_too_short(self):
        with self.assertRaises(WeakSigningKey):
            load_signing_key(b64url_encode(bytes(range(16))))

    def test_long_key_of_one_repeated_byte_is_rejected(self):
        with self.assertRaises(WeakSigningKey):
            load_signing_key(b64url_encode(b"\x00" * 64))

    def test_text_that_is_not_base64url_is_rejected(self):
        with self.assertRaises(WeakSigningKey):
            load_signing_key("not base64 at all! " * 4)

    def test_generated_key_is_accepted(self):
        self.assertGreaterEqual(len(load_signing_key(generate_signing_key())), MIN_KEY_BYTES)

    def test_surrounding_whitespace_from_env_files_is_ignored(self):
        configured = generate_signing_key()
        self.assertEqual(load_signing_key(configured + "\n"), load_signing_key(configured))

    def test_guessing_fails_against_a_generated_key(self):
        token = sign_token(ATTACKER_CLAIMS, load_signing_key(generate_signing_key()))
        self.assertIsNone(crack_secret(token, COMMON_SECRETS + three_letter_guesses()))


class TokenVerification(unittest.TestCase):
    def setUp(self):
        self.key = load_signing_key(generate_signing_key())

    def test_valid_token_round_trips(self):
        self.assertEqual(verify_token(sign_token(ATTACKER_CLAIMS, self.key), self.key), ATTACKER_CLAIMS)

    def test_token_signed_with_another_key_is_rejected(self):
        other_key = load_signing_key(generate_signing_key())
        with self.assertRaises(InvalidToken):
            verify_token(sign_token(ATTACKER_CLAIMS, other_key), self.key)

    def test_alg_none_header_is_rejected(self):
        header, payload, signature = sign_token(ATTACKER_CLAIMS, self.key).split(".")
        none_header = b64url_encode(b'{"alg":"none","typ":"JWT"}')
        with self.assertRaises(InvalidToken):
            verify_token(f"{none_header}.{payload}.{signature}", self.key)

    def test_malformed_token_is_rejected(self):
        with self.assertRaises(InvalidToken):
            verify_token("only.two", self.key)


if __name__ == "__main__":
    unittest.main()
