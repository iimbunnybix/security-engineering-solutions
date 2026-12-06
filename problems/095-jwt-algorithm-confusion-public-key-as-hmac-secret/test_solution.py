import hashlib
import hmac
import secrets
import unittest

from solution import (InvalidToken, VerificationKey, b64url, encode_token, generate_keypair,
                      naive_verify, rsa_sign, verify_token)

KEY_SEED = 95
USER_CLAIMS = {"sub": "user-42", "role": "customer"}
ADMIN_CLAIMS = {"sub": "attacker", "role": "admin"}

KEYS = generate_keypair(KEY_SEED)
PUBLIC_KEY_TEXT = KEYS.public_key_text()


def legit_token(claims: dict) -> str:
    """Token signed by the login service with the private key."""
    return encode_token({"alg": "RS256", "typ": "JWT"}, claims, lambda data: rsa_sign(data, KEYS))


def forged_hs256_token(claims: dict, secret_text: str) -> str:
    """Attacker's token: HS256 with the published public key as the HMAC secret."""
    def sign(data: bytes) -> bytes:
        return hmac.new(secret_text.encode(), data, hashlib.sha256).digest()
    return encode_token({"alg": "HS256", "typ": "JWT"}, claims, sign)


def rs256_key() -> VerificationKey:
    return VerificationKey("RS256", PUBLIC_KEY_TEXT)


class ReproduceProblem(unittest.TestCase):
    def test_forged_admin_token_signed_with_public_key_is_accepted(self):
        token = forged_hs256_token(ADMIN_CLAIMS, PUBLIC_KEY_TEXT)
        self.assertEqual(naive_verify(token, PUBLIC_KEY_TEXT)["role"], "admin")

    def test_legit_token_also_passes_naive_check(self):
        self.assertEqual(naive_verify(legit_token(USER_CLAIMS), PUBLIC_KEY_TEXT), USER_CLAIMS)


class FixAlgorithmBoundToKey(unittest.TestCase):
    def test_legit_rs256_token_is_accepted(self):
        self.assertEqual(verify_token(legit_token(USER_CLAIMS), rs256_key()), USER_CLAIMS)

    def test_hs256_token_signed_with_public_key_is_rejected(self):
        token = forged_hs256_token(ADMIN_CLAIMS, PUBLIC_KEY_TEXT)
        with self.assertRaises(InvalidToken):
            verify_token(token, rs256_key())

    def test_alg_none_token_is_rejected(self):
        token = encode_token({"alg": "none"}, ADMIN_CLAIMS, lambda data: b"")
        with self.assertRaises(InvalidToken):
            verify_token(token, rs256_key())

    def test_missing_alg_header_is_rejected(self):
        token = encode_token({"typ": "JWT"}, ADMIN_CLAIMS, lambda data: rsa_sign(data, KEYS))
        with self.assertRaises(InvalidToken):
            verify_token(token, rs256_key())

    def test_tampered_claims_with_original_signature_are_rejected(self):
        header, _payload, signature = legit_token(USER_CLAIMS).split(".")
        tampered_payload = b64url(b'{"sub": "user-42", "role": "admin"}')
        with self.assertRaises(InvalidToken):
            verify_token(f"{header}.{tampered_payload}.{signature}", rs256_key())

    def test_token_signed_by_another_key_pair_is_rejected(self):
        other_keys = generate_keypair(KEY_SEED + 1)
        token = encode_token({"alg": "RS256"}, USER_CLAIMS, lambda data: rsa_sign(data, other_keys))
        with self.assertRaises(InvalidToken):
            verify_token(token, rs256_key())

    def test_configured_hs256_key_still_works_for_internal_tokens(self):
        shared_secret = secrets.token_hex(32)
        token = forged_hs256_token(USER_CLAIMS, shared_secret)
        self.assertEqual(verify_token(token, VerificationKey("HS256", shared_secret)), USER_CLAIMS)

    def test_rs256_token_is_rejected_by_an_hs256_key(self):
        with self.assertRaises(InvalidToken):
            verify_token(legit_token(USER_CLAIMS), VerificationKey("HS256", secrets.token_hex(32)))

    def test_malformed_token_is_rejected(self):
        json_number = b64url(b"1")
        for bad in ("not-a-token", "a.b", "!!!.@@@.###", f"{json_number}.{json_number}.AA"):
            with self.subTest(token=bad), self.assertRaises(InvalidToken):
                verify_token(bad, rs256_key())


if __name__ == "__main__":
    unittest.main()
