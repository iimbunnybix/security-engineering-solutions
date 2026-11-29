import unittest

from solution import (CAPTCHA_AFTER_ACCOUNT_FAILURES, CLIENT_BLOCK_SECONDS,
                      MAX_FAILURES_PER_CLIENT, FakeClock, LoginAttempt, LoginService,
                      NaiveLoginService)

VICTIM = "priya@example.com"
ATTACKER_IP = "203.0.113.66"
VICTIM_IP = "198.51.100.7"


def correct_password() -> str:
    """Built at runtime so no credential-looking literal sits in the repo."""
    return "-".join(["correct", "horse", "battery"])


def setup(service_class):
    clock = FakeClock()
    return clock, service_class({VICTIM: correct_password()}, clock)


def attack(service, count: int = MAX_FAILURES_PER_CLIENT, ip: str = ATTACKER_IP) -> None:
    for attempt_number in range(count):
        service.login(LoginAttempt(VICTIM, f"guess-{attempt_number}", ip))


def victim_login(service, cookie: str | None = None, ip: str = VICTIM_IP, **kwargs):
    return service.login(LoginAttempt(VICTIM, correct_password(), ip, cookie), **kwargs)


class ReproduceProblem(unittest.TestCase):
    def test_attacker_locks_the_victim_out_with_five_guesses(self):
        clock, service = setup(NaiveLoginService)
        attack(service)
        outcome = victim_login(service)
        self.assertFalse(outcome.success)
        self.assertEqual(outcome.reason, "account locked")

    def test_attacker_can_keep_the_victim_locked_out_all_day(self):
        clock, service = setup(NaiveLoginService)
        for hour in range(24):
            attack(service)
            clock.advance(30 * 60)
            self.assertFalse(victim_login(service).success)
            clock.advance(30 * 60)


class FixPerClientThrottling(unittest.TestCase):
    def test_victim_on_another_ip_logs_in_during_an_attack(self):
        clock, service = setup(LoginService)
        attack(service)
        self.assertTrue(victim_login(service).success)

    def test_attacker_ip_is_blocked_for_this_account(self):
        clock, service = setup(LoginService)
        attack(service)
        outcome = service.login(LoginAttempt(VICTIM, correct_password(), ATTACKER_IP))
        self.assertEqual(outcome.reason, "too many attempts from this client")

    def test_attacker_block_expires(self):
        clock, service = setup(LoginService)
        attack(service)
        clock.advance(CLIENT_BLOCK_SECONDS + 1)
        outcome = service.login(LoginAttempt(VICTIM, "guess", ATTACKER_IP))
        self.assertEqual(outcome.reason, "wrong password")

    def test_known_device_logs_in_even_from_the_attackers_ip(self):
        clock, service = setup(LoginService)
        cookie = victim_login(service, ip=ATTACKER_IP).device_cookie
        attack(service)
        self.assertTrue(victim_login(service, cookie=cookie, ip=ATTACKER_IP).success)

    def test_forged_device_cookie_gets_no_separate_budget(self):
        clock, service = setup(LoginService)
        attack(service)
        outcome = victim_login(service, cookie="device-999", ip=ATTACKER_IP)
        self.assertEqual(outcome.reason, "too many attempts from this client")

    def test_distributed_attack_triggers_captcha_not_lockout(self):
        clock, service = setup(LoginService)
        for bot_number in range(CAPTCHA_AFTER_ACCOUNT_FAILURES):
            attack(service, count=1, ip=f"192.0.2.{bot_number}")
        self.assertTrue(victim_login(service).captcha_required)
        self.assertTrue(victim_login(service, captcha_solved=True).success)

    def test_known_device_needs_captcha_too_during_a_distributed_attack(self):
        clock, service = setup(LoginService)
        cookie = victim_login(service).device_cookie
        for bot_number in range(CAPTCHA_AFTER_ACCOUNT_FAILURES):
            attack(service, count=1, ip=f"192.0.2.{bot_number}")
        self.assertTrue(victim_login(service, cookie=cookie).captcha_required)

    def test_success_resets_the_clients_failure_count(self):
        clock, service = setup(LoginService)
        attack(service, count=MAX_FAILURES_PER_CLIENT - 1, ip=VICTIM_IP)
        victim_login(service)
        attack(service, count=MAX_FAILURES_PER_CLIENT - 1, ip=VICTIM_IP)
        self.assertTrue(victim_login(service).success)


if __name__ == "__main__":
    unittest.main()
