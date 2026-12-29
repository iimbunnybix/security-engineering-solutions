import secrets
import unittest

from solution import (BLOCKED, FAILED, SPRAY_DISTINCT_ACCOUNTS, STEP_UP_REQUIRED, SUCCESS,
                      WINDOW_SECONDS, AccountStore, LoginLimits, PasswordSprayGuard,
                      build_accounts, count_takeovers, naive_login, protected_login)

SEED = 7
COMMON_PASSWORD = "Password1"


def make_guard() -> PasswordSprayGuard:
    return PasswordSprayGuard(secrets.token_bytes(32))


def make_store(user_count: int, password_for_last_user: str = COMMON_PASSWORD) -> AccountStore:
    """Users with random passwords, except the last one, who uses a common password."""
    store = AccountStore()
    for number in range(user_count - 1):
        store.add(f"user{number}", secrets.token_urlsafe(12))
    store.add(f"user{user_count - 1}", password_for_last_user)
    return store


def spray_one_password(login, user_count: int, start: float = 0.0) -> list[str]:
    """Try COMMON_PASSWORD once per account, each from a new IP, one second apart."""
    outcomes = []
    for number in range(user_count):
        outcomes.append(login(f"user{number}", COMMON_PASSWORD, f"ip-{number}", start + number))
    return outcomes


class ReproduceProblem(unittest.TestCase):
    def test_spray_takes_over_every_account_with_a_common_password(self):
        store, usernames, weak_users = build_accounts(SEED)
        limits = LoginLimits()
        result = count_takeovers(lambda u, p, ip, now: naive_login(store, limits, u, p, ip, now),
                                 usernames)
        self.assertEqual(result["accounts_taken_over"], len(weak_users))
        self.assertEqual(len(weak_users), 39)

    def test_spray_never_trips_per_account_or_per_ip_limits(self):
        store, usernames, _ = build_accounts(SEED)
        limits = LoginLimits()
        result = count_takeovers(lambda u, p, ip, now: naive_login(store, limits, u, p, ip, now),
                                 usernames)
        self.assertEqual(result[BLOCKED], 0)


class FixPasswordSprayGuard(unittest.TestCase):
    def test_seeded_spray_takes_over_no_accounts(self):
        store, usernames, _ = build_accounts(SEED)
        limits, guard = LoginLimits(), make_guard()
        result = count_takeovers(
            lambda u, p, ip, now: protected_login(store, limits, guard, u, p, ip, now), usernames)
        self.assertEqual(result["accounts_taken_over"], 0)
        self.assertEqual(len(guard.alerts), 3)

    def test_sprayed_password_needs_step_up_even_when_correct(self):
        user_count = SPRAY_DISTINCT_ACCOUNTS + 1
        store, limits, guard = make_store(user_count), LoginLimits(), make_guard()
        outcomes = spray_one_password(
            lambda u, p, ip, now: protected_login(store, limits, guard, u, p, ip, now), user_count)
        self.assertEqual(outcomes[:-1], [FAILED] * SPRAY_DISTINCT_ACCOUNTS)
        self.assertEqual(outcomes[-1], STEP_UP_REQUIRED)

    def test_below_threshold_the_correct_password_still_works(self):
        user_count = SPRAY_DISTINCT_ACCOUNTS
        store, limits, guard = make_store(user_count), LoginLimits(), make_guard()
        outcomes = spray_one_password(
            lambda u, p, ip, now: protected_login(store, limits, guard, u, p, ip, now), user_count)
        self.assertEqual(outcomes[-1], SUCCESS)

    def test_ordinary_typos_with_different_passwords_never_trigger_step_up(self):
        store, limits, guard = make_store(500), LoginLimits(), make_guard()
        for number in range(500):
            typo = f"my-own-passw0rd-{number}"
            outcome = protected_login(store, limits, guard, f"user{number}", typo, f"ip-{number}",
                                      float(number))
            self.assertEqual(outcome, FAILED)
        self.assertEqual(guard.alerts, [])

    def test_repeated_failures_on_one_account_count_once(self):
        guard = make_guard()
        fingerprint = guard.fingerprint(COMMON_PASSWORD)
        for second in range(SPRAY_DISTINCT_ACCOUNTS * 2):
            guard.record_failure(fingerprint, "same-user", float(second))
        self.assertFalse(guard.is_sprayed(fingerprint, float(SPRAY_DISTINCT_ACCOUNTS * 2)))

    def test_step_up_ends_after_the_window_passes(self):
        user_count = SPRAY_DISTINCT_ACCOUNTS + 1
        store, limits, guard = make_store(user_count), LoginLimits(), make_guard()
        spray_one_password(
            lambda u, p, ip, now: protected_login(store, limits, guard, u, p, ip, now), user_count)
        later = user_count + WINDOW_SECONDS
        outcome = protected_login(store, limits, guard, f"user{user_count - 1}", COMMON_PASSWORD,
                                  "home-ip", later)
        self.assertEqual(outcome, SUCCESS)

    def test_alert_is_raised_once_per_sprayed_password(self):
        user_count = SPRAY_DISTINCT_ACCOUNTS * 3
        store, limits, guard = make_store(user_count, "a-strong-unique-one"), LoginLimits(), make_guard()
        spray_one_password(
            lambda u, p, ip, now: protected_login(store, limits, guard, u, p, ip, now), user_count)
        self.assertEqual(len(guard.alerts), 1)
        self.assertNotIn(COMMON_PASSWORD, guard.alerts[0])

    def test_fingerprint_depends_on_the_server_secret(self):
        first, second = make_guard(), make_guard()
        self.assertNotEqual(first.fingerprint(COMMON_PASSWORD), second.fingerprint(COMMON_PASSWORD))
        self.assertEqual(first.fingerprint(COMMON_PASSWORD), first.fingerprint(COMMON_PASSWORD))

    def test_per_account_limit_still_applies(self):
        store, limits, guard = make_store(2), LoginLimits(), make_guard()
        outcomes = []
        for attempt in range(6):
            outcomes.append(protected_login(store, limits, guard, "user0", f"guess-{attempt}",
                                            f"ip-{attempt}", float(attempt)))
        self.assertEqual(outcomes[-1], BLOCKED)


if __name__ == "__main__":
    unittest.main()
