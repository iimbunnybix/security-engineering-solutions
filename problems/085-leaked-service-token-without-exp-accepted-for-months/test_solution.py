import hashlib
import json
import unittest

from solution import (CLOCK_SKEW_LEEWAY_SECONDS, MAX_TOKEN_LIFETIME_SECONDS, TokenRejected,
                      base64url_encode, compute_signature, naive_verify, sign_token, verify_token)

START = 1_700_000_000          # a fixed "now" for the fake clock
SIX_MONTHS = 183 * 24 * 60 * 60


def make_test_key(label: str) -> bytes:
    """Derive a throwaway signing key at runtime so no secret is stored in the file."""
    return hashlib.sha256(("unit-test-" + label).encode()).digest()


KEY = make_test_key("service")


class FakeClock:
    """A clock the test moves by hand."""

    def __init__(self, now: float) -> None:
        self.current = now

    def now(self) -> float:
        return self.current

    def advance(self, seconds: float) -> None:
        self.current += seconds


def token_with(**claims) -> str:
    return sign_token({"sub": "billing-worker", **claims}, KEY)


def fresh_token(lifetime: float = 15 * 60) -> str:
    return token_with(iat=START, exp=START + lifetime)


def token_with_raw_payload(payload_json: str) -> str:
    """Sign a payload written as raw JSON text (to smuggle NaN and similar)."""
    header = base64url_encode(json.dumps({"alg": "HS256"}).encode())
    payload = base64url_encode(payload_json.encode())
    return f"{header}.{payload}.{compute_signature(header + '.' + payload, KEY)}"


class ReproduceProblem(unittest.TestCase):
    def test_token_without_exp_is_still_accepted_six_months_later(self):
        clock = FakeClock(START)
        leaked = token_with(iat=START)
        clock.advance(SIX_MONTHS)
        self.assertEqual(naive_verify(leaked, KEY, clock)["sub"], "billing-worker")

    def test_token_issued_in_the_future_is_accepted(self):
        token = token_with(iat=START + SIX_MONTHS, exp=START + SIX_MONTHS + 60)
        self.assertTrue(naive_verify(token, KEY, FakeClock(START)))

    def test_nan_exp_is_never_expired(self):
        token = token_with_raw_payload('{"exp": NaN}')
        self.assertTrue(naive_verify(token, KEY, FakeClock(START + SIX_MONTHS)))


class FixRequireBoundedExpiry(unittest.TestCase):
    def test_fresh_token_is_accepted(self):
        claims = verify_token(fresh_token(), KEY, FakeClock(START))
        self.assertEqual(claims["sub"], "billing-worker")

    def test_token_without_exp_is_rejected(self):
        with self.assertRaises(TokenRejected):
            verify_token(token_with(iat=START), KEY, FakeClock(START))

    def test_token_without_iat_is_rejected(self):
        with self.assertRaises(TokenRejected):
            verify_token(token_with(exp=START + 60), KEY, FakeClock(START))

    def test_expired_token_is_rejected_after_the_leeway(self):
        clock = FakeClock(START)
        token = fresh_token(lifetime=60)
        clock.advance(60 + CLOCK_SKEW_LEEWAY_SECONDS)
        with self.assertRaises(TokenRejected):
            verify_token(token, KEY, clock)

    def test_just_expired_token_is_accepted_within_the_leeway(self):
        clock = FakeClock(START)
        token = fresh_token(lifetime=60)
        clock.advance(60 + CLOCK_SKEW_LEEWAY_SECONDS - 1)
        self.assertTrue(verify_token(token, KEY, clock))

    def test_token_at_the_maximum_lifetime_is_accepted(self):
        self.assertTrue(verify_token(fresh_token(MAX_TOKEN_LIFETIME_SECONDS), KEY, FakeClock(START)))

    def test_token_one_second_over_the_maximum_lifetime_is_rejected(self):
        with self.assertRaises(TokenRejected):
            verify_token(fresh_token(MAX_TOKEN_LIFETIME_SECONDS + 1), KEY, FakeClock(START))

    def test_exp_before_iat_is_rejected(self):
        with self.assertRaises(TokenRejected):
            verify_token(token_with(iat=START, exp=START - 1), KEY, FakeClock(START))

    def test_huge_integer_exp_is_rejected_without_crashing(self):
        with self.assertRaises(TokenRejected):
            verify_token(token_with(iat=START, exp=10 ** 400), KEY, FakeClock(START))


class FixRejectBadClaimTypes(unittest.TestCase):
    def assert_rejected_exp(self, exp_json: str) -> None:
        token = token_with_raw_payload(f'{{"iat": {START}, "exp": {exp_json}}}')
        with self.assertRaises(TokenRejected):
            verify_token(token, KEY, FakeClock(START))

    def test_nan_exp_is_rejected(self):
        self.assert_rejected_exp("NaN")

    def test_infinite_exp_is_rejected(self):
        self.assert_rejected_exp("Infinity")

    def test_boolean_exp_is_rejected(self):
        self.assert_rejected_exp("true")

    def test_string_exp_is_rejected(self):
        self.assert_rejected_exp(f'"{START + 60}"')

    def test_null_exp_is_rejected(self):
        self.assert_rejected_exp("null")

    def test_float_timestamps_are_accepted(self):
        token = token_with(iat=START + 0.5, exp=START + 60.5)
        self.assertTrue(verify_token(token, KEY, FakeClock(START)))


class FixNotBeforeAndIssuedAt(unittest.TestCase):
    def test_token_issued_in_the_future_is_rejected(self):
        later = START + CLOCK_SKEW_LEEWAY_SECONDS + 1
        with self.assertRaises(TokenRejected):
            verify_token(token_with(iat=later, exp=later + 60), KEY, FakeClock(START))

    def test_small_clock_skew_on_iat_is_tolerated(self):
        later = START + CLOCK_SKEW_LEEWAY_SECONDS
        self.assertTrue(verify_token(token_with(iat=later, exp=later + 60), KEY, FakeClock(START)))

    def test_token_before_nbf_is_rejected(self):
        token = token_with(iat=START, exp=START + 600, nbf=START + 300)
        with self.assertRaises(TokenRejected):
            verify_token(token, KEY, FakeClock(START))

    def test_token_after_nbf_is_accepted(self):
        clock = FakeClock(START)
        token = token_with(iat=START, exp=START + 600, nbf=START + 300)
        clock.advance(300)
        self.assertTrue(verify_token(token, KEY, clock))

    def test_non_numeric_nbf_is_rejected(self):
        token = token_with(iat=START, exp=START + 60, nbf="soon")
        with self.assertRaises(TokenRejected):
            verify_token(token, KEY, FakeClock(START))


class SignatureStillChecked(unittest.TestCase):
    def test_token_signed_with_another_key_is_rejected(self):
        forged = sign_token({"iat": START, "exp": START + 60}, make_test_key("attacker"))
        with self.assertRaises(TokenRejected):
            verify_token(forged, KEY, FakeClock(START))

    def test_garbage_token_is_rejected(self):
        for garbage in ["", "a.b", "a.b.c", "!!.??.**", None]:
            with self.subTest(token=garbage), self.assertRaises(TokenRejected):
                verify_token(garbage, KEY, FakeClock(START))

    def test_payload_that_is_not_an_object_is_rejected(self):
        with self.assertRaises(TokenRejected):
            verify_token(token_with_raw_payload("[1, 2]"), KEY, FakeClock(START))


if __name__ == "__main__":
    unittest.main()
