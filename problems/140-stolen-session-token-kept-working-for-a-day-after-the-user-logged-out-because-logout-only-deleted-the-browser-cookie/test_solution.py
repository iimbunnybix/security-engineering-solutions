import secrets
import unittest

from solution import (
    TOKEN_LIFETIME_SECONDS,
    InvalidToken,
    SessionGuard,
    TokenSigner,
    naive_logout,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        return self.now


def make_guard():
    clock = FakeClock()
    # Built at runtime: no key material is stored in the repository.
    signer = TokenSigner(secrets.token_bytes(32), clock)
    return signer, SessionGuard(signer, clock), clock


class ReproduceProblem(unittest.TestCase):
    def test_token_still_works_after_naive_logout(self):
        signer, _, clock = make_guard()
        token = signer.issue("user-7")
        naive_logout(token)
        clock.now += 60 * 60
        self.assertEqual(signer.verify_signature_and_expiry(token)["sub"], "user-7")


class FixLogout(unittest.TestCase):
    def test_token_is_rejected_after_logout(self):
        signer, guard, _ = make_guard()
        token = signer.issue("user-7")
        guard.logout(token)
        with self.assertRaisesRegex(InvalidToken, "logged out"):
            guard.verify(token)

    def test_other_devices_stay_signed_in_after_a_single_logout(self):
        signer, guard, _ = make_guard()
        laptop = signer.issue("user-7")
        phone = signer.issue("user-7")
        guard.logout(laptop)
        self.assertEqual(guard.verify(phone), "user-7")

    def test_logout_everywhere_rejects_every_older_token(self):
        signer, guard, clock = make_guard()
        laptop = signer.issue("user-7")
        phone = signer.issue("user-7")
        clock.now += 1
        guard.logout_everywhere("user-7")
        for token in (laptop, phone):
            with self.assertRaises(InvalidToken):
                guard.verify(token)

    def test_new_login_after_logout_everywhere_works(self):
        signer, guard, clock = make_guard()
        guard.logout_everywhere("user-7")
        clock.now += 1
        self.assertEqual(guard.verify(signer.issue("user-7")), "user-7")


class FixStillChecksBasics(unittest.TestCase):
    def test_forged_token_is_rejected(self):
        signer, guard, _ = make_guard()
        _, _, user_signature = signer.issue("user-7").partition(".")
        admin_payload, _, _ = signer.issue("admin").partition(".")
        with self.assertRaisesRegex(InvalidToken, "signature"):
            guard.verify(admin_payload + "." + user_signature)

    def test_expired_token_is_rejected(self):
        signer, guard, clock = make_guard()
        token = signer.issue("user-7")
        clock.now += TOKEN_LIFETIME_SECONDS
        with self.assertRaisesRegex(InvalidToken, "expired"):
            guard.verify(token)


class FixRevocationListStaysSmall(unittest.TestCase):
    def test_revocation_entries_are_pruned_once_the_token_expires(self):
        signer, guard, clock = make_guard()
        for _ in range(3):
            guard.logout(signer.issue("user-7"))
        self.assertEqual(guard.prune(), 0)
        clock.now += TOKEN_LIFETIME_SECONDS
        self.assertEqual(guard.prune(), 3)


if __name__ == "__main__":
    unittest.main()
