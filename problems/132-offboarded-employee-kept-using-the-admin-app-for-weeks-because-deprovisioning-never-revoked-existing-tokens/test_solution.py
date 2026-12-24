import unittest

from solution import (DAY_SECONDS, TOKEN_LIFETIME_SECONDS, AccessDenied, AccessService, FakeClock,
                      Token, authenticate, deprovision, naive_authenticate, naive_deprovision)

THREE_WEEKS = 21 * DAY_SECONDS


def service_with_two_employees() -> tuple[AccessService, FakeClock]:
    clock = FakeClock()
    service = AccessService(clock)
    service.add_user("leaver")
    service.add_user("colleague")
    return service, clock


class ReproduceProblem(unittest.TestCase):
    def test_leavers_token_still_works_three_weeks_after_offboarding(self):
        service, clock = service_with_two_employees()
        token = service.log_in("leaver")
        naive_deprovision(service, "leaver")
        clock.advance(THREE_WEEKS)
        self.assertEqual(naive_authenticate(service, token), "leaver")

    def test_leaver_cannot_log_in_again_which_made_offboarding_look_done(self):
        service, _clock = service_with_two_employees()
        naive_deprovision(service, "leaver")
        with self.assertRaises(AccessDenied):
            service.log_in("leaver")


class FixRevokeAndRecheck(unittest.TestCase):
    def test_leavers_token_is_rejected_right_after_offboarding(self):
        service, _clock = service_with_two_employees()
        token = service.log_in("leaver")
        deprovision(service, "leaver")
        with self.assertRaises(AccessDenied):
            authenticate(service, token)

    def test_every_token_of_the_leaver_is_revoked(self):
        service, _clock = service_with_two_employees()
        laptop = service.log_in("leaver")
        script = service.log_in("leaver")
        self.assertEqual(deprovision(service, "leaver"), 2)
        for token in (laptop, script):
            with self.assertRaises(AccessDenied):
                authenticate(service, token)

    def test_colleagues_are_not_affected(self):
        service, _clock = service_with_two_employees()
        colleague_token = service.log_in("colleague")
        service.log_in("leaver")
        deprovision(service, "leaver")
        self.assertEqual(authenticate(service, colleague_token), "colleague")

    def test_inactive_account_fails_even_if_a_token_was_missed(self):
        service, _clock = service_with_two_employees()
        # A token written after revocation ran, e.g. a login racing the SCIM call.
        service.active_users["leaver"] = False
        service.tokens["missed-token"] = Token("leaver", TOKEN_LIFETIME_SECONDS)
        with self.assertRaises(AccessDenied):
            authenticate(service, "missed-token")

    def test_token_for_unknown_user_is_rejected(self):
        service, _clock = service_with_two_employees()
        service.tokens["orphan-token"] = Token("deleted-user", TOKEN_LIFETIME_SECONDS)
        with self.assertRaises(AccessDenied):
            authenticate(service, "orphan-token")

    def test_reactivated_user_must_log_in_again(self):
        service, _clock = service_with_two_employees()
        old_token = service.log_in("leaver")
        deprovision(service, "leaver")
        service.reactivate("leaver")
        with self.assertRaises(AccessDenied):
            authenticate(service, old_token)
        new_token = service.log_in("leaver")
        self.assertEqual(authenticate(service, new_token), "leaver")

    def test_expired_token_is_rejected(self):
        service, clock = service_with_two_employees()
        token = service.log_in("colleague")
        clock.advance(TOKEN_LIFETIME_SECONDS)
        with self.assertRaises(AccessDenied):
            authenticate(service, token)

    def test_unknown_token_is_rejected(self):
        service, _clock = service_with_two_employees()
        with self.assertRaises(AccessDenied):
            authenticate(service, "not-a-token")

    def test_tokens_are_random_and_unique(self):
        service, _clock = service_with_two_employees()
        self.assertNotEqual(service.log_in("colleague"), service.log_in("colleague"))


if __name__ == "__main__":
    unittest.main()
