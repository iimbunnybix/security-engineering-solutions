import secrets
import unittest

from solution import (DENIED, MFA_REQUIRED, OK, SECONDS_PER_DAY, TRUSTED_DEVICE_DAYS,
                      AccountStore, FakeClock, NaiveLogin, TrustedDeviceLogin)

VICTIM = "priya@mail.example"
ATTACKER = "attacker@mail.example"


def random_code() -> str:
    return f"{secrets.randbelow(10**6):06d}"


class LoginTestCase(unittest.TestCase):
    """Two accounts; the attacker knows the victim's password, not her MFA code."""
    login_class = TrustedDeviceLogin

    def setUp(self):
        self.clock = FakeClock(now=1_000.0)
        self.store = AccountStore(self.clock)
        self.victim_password = secrets.token_urlsafe(12)
        self.attacker_password = secrets.token_urlsafe(12)
        self.victim_code, self.attacker_code = random_code(), random_code()
        self.store.add(VICTIM, self.victim_password, self.victim_code)
        self.store.add(ATTACKER, self.attacker_password, self.attacker_code)
        self.service = self.login_class(self.store)

    def attackers_own_device_token(self) -> str:
        result = self.service.login(ATTACKER, self.attacker_password, self.attacker_code, remember=True)
        return result.device_token

    def victim_device_token(self) -> str:
        result = self.service.login(VICTIM, self.victim_password, self.victim_code, remember=True)
        return result.device_token


class ReproduceProblem(LoginTestCase):
    login_class = NaiveLogin

    def test_stolen_password_alone_is_stopped_by_mfa(self):
        self.assertEqual(self.service.login(VICTIM, self.victim_password).status, MFA_REQUIRED)

    def test_attackers_own_device_token_skips_the_victims_mfa(self):
        token = self.attackers_own_device_token()
        result = self.service.login(VICTIM, self.victim_password, device_token=token)
        self.assertEqual(result.status, OK)

    def test_device_token_never_expires(self):
        token = self.victim_device_token()
        self.clock.now += 365 * SECONDS_PER_DAY
        self.assertEqual(self.service.login(VICTIM, self.victim_password, device_token=token).status, OK)


class FixBindDeviceToAccount(LoginTestCase):
    def test_attackers_device_token_does_not_skip_the_victims_mfa(self):
        token = self.attackers_own_device_token()
        result = self.service.login(VICTIM, self.victim_password, device_token=token)
        self.assertEqual(result.status, MFA_REQUIRED)

    def test_own_remembered_device_still_skips_mfa(self):
        token = self.victim_device_token()
        self.assertEqual(self.service.login(VICTIM, self.victim_password, device_token=token).status, OK)

    def test_remembered_device_expires_after_30_days(self):
        token = self.victim_device_token()
        self.clock.now += TRUSTED_DEVICE_DAYS * SECONDS_PER_DAY
        self.assertEqual(self.service.login(VICTIM, self.victim_password, device_token=token).status,
                         MFA_REQUIRED)

    def test_password_reset_revokes_remembered_devices(self):
        token = self.victim_device_token()
        self.clock.now += 60
        new_password = secrets.token_urlsafe(12)
        self.store.change_password(VICTIM, new_password)
        self.assertEqual(self.service.login(VICTIM, new_password, device_token=token).status, MFA_REQUIRED)

    def test_device_remembered_after_the_reset_is_trusted(self):
        self.store.change_password(VICTIM, self.victim_password)
        self.clock.now += 1
        token = self.victim_device_token()
        self.assertEqual(self.service.login(VICTIM, self.victim_password, device_token=token).status, OK)

    def test_device_token_never_replaces_the_password(self):
        token = self.victim_device_token()
        self.assertEqual(self.service.login(VICTIM, "wrong", device_token=token).status, DENIED)

    def test_made_up_device_token_is_ignored(self):
        result = self.service.login(VICTIM, self.victim_password, device_token="made-up")
        self.assertEqual(result.status, MFA_REQUIRED)

    def test_only_token_hashes_are_stored(self):
        token = self.victim_device_token()
        self.assertNotIn(token, self.service.devices)

    def test_login_without_remember_sets_no_device_token(self):
        result = self.service.login(VICTIM, self.victim_password, self.victim_code)
        self.assertIsNone(result.device_token)


if __name__ == "__main__":
    unittest.main()
