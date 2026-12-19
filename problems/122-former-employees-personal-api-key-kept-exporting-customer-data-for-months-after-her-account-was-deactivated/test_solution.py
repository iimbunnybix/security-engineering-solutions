import unittest

from solution import (Directory, Unauthorized, User, authenticate, deactivate_user,
                      original_authenticate, original_deactivate_user)


def directory_with_employee() -> tuple[Directory, str]:
    """An org with one employee who has created a personal API key."""
    directory = Directory()
    directory.users["priya"] = User("priya", org_id="acme")
    key = directory.create_key("priya")
    return directory, key


class ReproduceProblem(unittest.TestCase):
    def test_key_still_works_after_the_owner_is_deactivated(self):
        directory, key = directory_with_employee()
        original_deactivate_user(directory, "priya")
        self.assertEqual(original_authenticate(directory, key).owner_id, "priya")

    def test_key_still_works_after_the_owner_moves_to_another_org(self):
        directory, key = directory_with_employee()
        directory.users["priya"].org_id = "other-company"
        self.assertEqual(original_authenticate(directory, key).org_id, "acme")


class FixOwnerCheckedOnEveryRequest(unittest.TestCase):
    def test_active_owner_key_is_accepted(self):
        directory, key = directory_with_employee()
        self.assertEqual(authenticate(directory, key).owner_id, "priya")

    def test_key_of_deactivated_owner_is_rejected_even_without_revocation(self):
        directory, key = directory_with_employee()
        original_deactivate_user(directory, "priya")
        with self.assertRaises(Unauthorized):
            authenticate(directory, key)

    def test_key_is_rejected_once_owner_leaves_the_org(self):
        directory, key = directory_with_employee()
        directory.users["priya"].org_id = "other-company"
        with self.assertRaises(Unauthorized):
            authenticate(directory, key)

    def test_key_of_deleted_owner_is_rejected(self):
        directory, key = directory_with_employee()
        del directory.users["priya"]
        with self.assertRaises(Unauthorized):
            authenticate(directory, key)

    def test_unknown_key_is_rejected(self):
        directory, _ = directory_with_employee()
        with self.assertRaises(Unauthorized):
            authenticate(directory, "demo_" + "x" * 32)


class FixOffboardingRevokesKeys(unittest.TestCase):
    def test_deactivation_revokes_every_key_of_the_user(self):
        directory, first_key = directory_with_employee()
        second_key = directory.create_key("priya")
        self.assertEqual(deactivate_user(directory, "priya"), 2)
        for key in (first_key, second_key):
            with self.assertRaises(Unauthorized):
                original_authenticate(directory, key)

    def test_reactivation_does_not_bring_old_keys_back(self):
        directory, key = directory_with_employee()
        deactivate_user(directory, "priya")
        directory.users["priya"].active = True
        with self.assertRaises(Unauthorized):
            authenticate(directory, key)

    def test_colleagues_keys_keep_working(self):
        directory, _ = directory_with_employee()
        directory.users["sam"] = User("sam", org_id="acme")
        sams_key = directory.create_key("sam")
        deactivate_user(directory, "priya")
        self.assertEqual(authenticate(directory, sams_key).owner_id, "sam")

    def test_only_hashes_are_stored(self):
        directory, key = directory_with_employee()
        self.assertNotIn(key, directory.keys)


if __name__ == "__main__":
    unittest.main()
