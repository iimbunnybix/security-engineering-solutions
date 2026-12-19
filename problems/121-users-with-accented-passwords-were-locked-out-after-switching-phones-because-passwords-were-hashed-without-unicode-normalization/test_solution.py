import unittest

from solution import (OriginalPasswordStore, PasswordStore, composed, decomposed,
                      normalize_password)

# Low iteration count keeps the tests fast; production uses PBKDF2_ITERATIONS.
TEST_ITERATIONS = 1_000
PASSWORD = "Crème brûlée à 7h"


class ReproduceProblem(unittest.TestCase):
    def test_the_two_forms_look_identical_but_differ(self):
        self.assertNotEqual(composed(PASSWORD), decomposed(PASSWORD))
        self.assertEqual(len(composed(PASSWORD)), 17)
        self.assertEqual(len(decomposed(PASSWORD)), 21)

    def test_password_set_on_one_device_fails_on_the_other(self):
        store = OriginalPasswordStore(TEST_ITERATIONS)
        store.set_password("marie", decomposed(PASSWORD))
        self.assertTrue(store.verify("marie", decomposed(PASSWORD)))
        self.assertFalse(store.verify("marie", composed(PASSWORD)))


class FixNormalizeBeforeHashing(unittest.TestCase):
    def test_either_form_logs_in(self):
        store = PasswordStore(TEST_ITERATIONS)
        store.set_password("marie", decomposed(PASSWORD))
        self.assertTrue(store.verify("marie", composed(PASSWORD)))
        self.assertTrue(store.verify("marie", decomposed(PASSWORD)))

    def test_wrong_password_is_still_rejected(self):
        store = PasswordStore(TEST_ITERATIONS)
        store.set_password("marie", PASSWORD)
        self.assertFalse(store.verify("marie", "Creme brulee a 7h"))

    def test_unknown_user_is_rejected(self):
        self.assertFalse(PasswordStore(TEST_ITERATIONS).verify("nobody", PASSWORD))

    def test_full_width_digits_fold_to_ascii(self):
        self.assertEqual(normalize_password("pass\uff17"), "pass7")

    def test_ascii_password_is_unchanged(self):
        self.assertEqual(normalize_password("correct horse"), "correct horse")


class FixLegacyHashUpgrade(unittest.TestCase):
    def legacy_store(self) -> PasswordStore:
        """A fixed store holding a hash written by the original code."""
        original = OriginalPasswordStore(TEST_ITERATIONS)
        original.set_password("marie", decomposed(PASSWORD))
        store = PasswordStore(TEST_ITERATIONS)
        store.records = original.records
        return store

    def test_legacy_user_can_log_in_from_the_other_device(self):
        self.assertTrue(self.legacy_store().verify("marie", composed(PASSWORD)))

    def test_successful_legacy_login_rehashes_normalized(self):
        store = self.legacy_store()
        store.verify("marie", composed(PASSWORD))
        self.assertTrue(store.records["marie"].normalized)
        self.assertTrue(store.verify("marie", decomposed(PASSWORD)))

    def test_failed_legacy_login_leaves_the_record_alone(self):
        store = self.legacy_store()
        old_record = store.records["marie"]
        self.assertFalse(store.verify("marie", "wrong"))
        self.assertIs(store.records["marie"], old_record)


if __name__ == "__main__":
    unittest.main()
