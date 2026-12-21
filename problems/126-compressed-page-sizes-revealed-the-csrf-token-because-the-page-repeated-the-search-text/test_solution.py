import random
import unittest

from solution import (
    TOKEN_BYTES,
    TOKEN_FIELD_START,
    guess_score,
    is_valid_token,
    mask_token,
    naive_render,
    recover_token_from_sizes,
    render,
)

TOKEN_SEED = 0
MASK_SEED = 1


def make_token(seed: int = TOKEN_SEED) -> bytes:
    """A fake session token, built at run time from a seed."""
    return random.Random(seed).randbytes(TOKEN_BYTES)


class SeededRender:
    """The fixed page with repeatable random masks."""

    def __init__(self) -> None:
        self.random_bytes = random.Random(MASK_SEED).randbytes

    def __call__(self, search_text: str, token: bytes) -> bytes:
        return render(search_text, token, self.random_bytes)


def leading_digits_correct(recovered: str, token: bytes) -> int:
    """How many digits were recovered before the first mistake."""
    correct = 0
    for recovered_digit, real_digit in zip(recovered, token.hex()):
        if recovered_digit != real_digit:
            break
        correct += 1
    return correct


class ReproduceProblem(unittest.TestCase):
    def test_correct_first_digit_makes_the_page_smaller(self):
        token = make_token()
        correct_digit = token.hex()[0]
        self.assertGreater(guess_score(naive_render, token, TOKEN_FIELD_START, correct_digit), 0)

    def test_whole_token_is_recovered_from_response_sizes(self):
        token = make_token()
        self.assertEqual(recover_token_from_sizes(naive_render, token), token.hex())


class FixMasksTheToken(unittest.TestCase):
    def test_response_sizes_no_longer_reveal_the_token(self):
        token = make_token()
        recovered = recover_token_from_sizes(SeededRender(), token)
        self.assertLess(leading_digits_correct(recovered, token), 4)

    def test_token_text_is_different_in_every_response(self):
        token = make_token()
        self.assertNotEqual(mask_token(token), mask_token(token))

    def test_real_token_never_appears_in_the_masked_text(self):
        token = make_token()
        self.assertNotIn(token.hex(), mask_token(token))


class FixStillProtectsForms(unittest.TestCase):
    def test_every_masked_form_of_the_token_is_accepted(self):
        token = make_token()
        self.assertTrue(is_valid_token(mask_token(token), token))
        self.assertTrue(is_valid_token(mask_token(token), token))

    def test_token_of_another_session_is_rejected(self):
        self.assertFalse(is_valid_token(mask_token(make_token(seed=99)), make_token()))

    def test_changed_token_is_rejected(self):
        token = make_token()
        masked = mask_token(token)
        changed_digit = "0" if masked[-1] != "0" else "1"
        self.assertFalse(is_valid_token(masked[:-1] + changed_digit, token))

    def test_malformed_tokens_are_rejected_without_a_crash(self):
        token = make_token()
        for submitted in ("", "abc", "not hex", "é", token.hex(), mask_token(token) + "00"):
            with self.subTest(submitted=submitted):
                self.assertFalse(is_valid_token(submitted, token))


if __name__ == "__main__":
    unittest.main()
