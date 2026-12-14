import unittest

from solution import (DEFAULT_ROLES, EmailOwnedByAnotherIdentity, IdTokenClaims,
                      UserDirectory, naive_sso_login, offboard, sso_login)

ISSUER = "https://login.example-corp.test"
OTHER_ISSUER = "https://partner-idp.example.test"
RECYCLED_EMAIL = "priya@example-corp.test"


def former_admin_claims() -> IdTokenClaims:
    return IdTokenClaims(ISSUER, "00u-former-admin", RECYCLED_EMAIL)


def new_hire_claims() -> IdTokenClaims:
    # Same address, reassigned to a different person, who gets a new subject id.
    return IdTokenClaims(ISSUER, "00u-new-hire", RECYCLED_EMAIL)


def directory_with_linked_admin() -> UserDirectory:
    directory = UserDirectory()
    directory.add(RECYCLED_EMAIL, {"employee", "payroll-admin"}, ISSUER, "00u-former-admin")
    return directory


class ReproduceProblem(unittest.TestCase):
    def test_new_hire_with_recycled_email_gets_the_former_admins_account(self):
        directory = UserDirectory()
        directory.add(RECYCLED_EMAIL, {"employee", "payroll-admin"})
        user = naive_sso_login(directory, new_hire_claims())
        self.assertIn("payroll-admin", user.roles)

    def test_new_hire_and_former_admin_share_one_account(self):
        directory = UserDirectory()
        admin = directory.add(RECYCLED_EMAIL, {"employee", "payroll-admin"})
        user = naive_sso_login(directory, new_hire_claims())
        self.assertIs(user, admin)


class FixLinkBySubject(unittest.TestCase):
    def test_returning_user_is_matched_by_subject(self):
        directory = directory_with_linked_admin()
        user = sso_login(directory, former_admin_claims())
        self.assertIn("payroll-admin", user.roles)

    def test_new_hire_with_recycled_email_is_refused_not_merged(self):
        directory = directory_with_linked_admin()
        with self.assertRaises(EmailOwnedByAnotherIdentity):
            sso_login(directory, new_hire_claims())

    def test_after_offboarding_and_email_change_new_hire_gets_a_fresh_account(self):
        directory = directory_with_linked_admin()
        former = directory.find_by_subject(ISSUER, "00u-former-admin")
        offboard(former)
        former.email = "former.priya@archived.example-corp.test"
        user = sso_login(directory, new_hire_claims())
        self.assertIsNot(user, former)
        self.assertEqual(user.roles, set(DEFAULT_ROLES))

    def test_email_change_at_the_idp_keeps_the_same_account(self):
        directory = directory_with_linked_admin()
        renamed = IdTokenClaims(ISSUER, "00u-former-admin", "priya.k@example-corp.test")
        user = sso_login(directory, renamed)
        self.assertEqual(user.email, "priya.k@example-corp.test")
        self.assertIn("payroll-admin", user.roles)

    def test_same_subject_from_another_issuer_is_a_different_person(self):
        directory = directory_with_linked_admin()
        foreign = IdTokenClaims(OTHER_ISSUER, "00u-former-admin", "x@partner.example.test")
        user = sso_login(directory, foreign)
        self.assertNotIn("payroll-admin", user.roles)

    def test_email_matching_is_case_insensitive_for_collisions(self):
        directory = directory_with_linked_admin()
        shouting = IdTokenClaims(ISSUER, "00u-new-hire", RECYCLED_EMAIL.upper())
        with self.assertRaises(EmailOwnedByAnotherIdentity):
            sso_login(directory, shouting)


class FixUnlinkedLegacyAccounts(unittest.TestCase):
    def test_unlinked_account_with_same_email_is_flagged_for_review(self):
        directory = UserDirectory()
        legacy = directory.add(RECYCLED_EMAIL, {"employee", "payroll-admin"})
        with self.assertRaises(EmailOwnedByAnotherIdentity):
            sso_login(directory, new_hire_claims())
        self.assertTrue(legacy.needs_review)
        self.assertIsNone(legacy.subject)

    def test_brand_new_email_creates_a_linked_account_with_default_roles(self):
        directory = UserDirectory()
        user = sso_login(directory, new_hire_claims())
        self.assertEqual((user.issuer, user.subject), (ISSUER, "00u-new-hire"))
        self.assertEqual(user.roles, set(DEFAULT_ROLES))


if __name__ == "__main__":
    unittest.main()
