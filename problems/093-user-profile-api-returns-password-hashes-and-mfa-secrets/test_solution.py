import secrets
import unittest

from solution import (ALLOWED_FIELDS, PUBLIC_FIELDS, SENSITIVE_FIELDS, Audience, User,
                      check_allowlists, denylist_serialize_user, get_user_response,
                      list_team_response, naive_serialize_user, serialize_user)


def make_user(user_id: int, role: str = "member") -> User:
    """A user row with fake, randomly generated secret values."""
    return User(
        user_id=user_id,
        display_name=f"User {user_id}",
        avatar_url=f"https://cdn.example.test/avatars/{user_id}.png",
        email=f"user{user_id}@example.test",
        role=role,
        password_hash="$argon2id$fake$" + secrets.token_hex(16),
        mfa_secret=secrets.token_hex(10),
        reset_token=secrets.token_urlsafe(16),
        failed_login_count=3,
        is_fraud_flagged=True,
        internal_notes="chargeback dispute open",
        last_login_ip="203.0.113.7",
        stripe_customer_id="cus_" + secrets.token_hex(6),
    )


def all_responses(viewer: User, team: list[User]) -> list[dict]:
    """Every response the API can produce for this viewer."""
    responses = list_team_response(viewer, team)
    for member in team:
        responses.append(get_user_response(viewer, member))
    return responses


class ReproduceProblem(unittest.TestCase):
    def test_full_record_serialization_sends_password_hash_and_mfa_secret(self):
        user = make_user(1)
        data = naive_serialize_user(user)
        self.assertEqual(data["password_hash"], user.password_hash)
        self.assertEqual(data["mfa_secret"], user.mfa_secret)
        self.assertEqual(data["reset_token"], user.reset_token)

    def test_denylist_still_leaks_internal_flags(self):
        data = denylist_serialize_user(make_user(1))
        self.assertTrue(data["is_fraud_flagged"])
        self.assertIn("internal_notes", data)

    def test_denylist_leaks_a_column_added_after_it_was_written(self):
        self.assertIn("stripe_customer_id", denylist_serialize_user(make_user(1)))


class FixAllowlistSerializers(unittest.TestCase):
    def setUp(self):
        self.admin = make_user(1, role="admin")
        self.member = make_user(2)
        self.other = make_user(3)
        self.team = [self.admin, self.member, self.other]

    def test_no_response_for_any_viewer_contains_a_sensitive_field(self):
        for viewer in self.team:
            for response in all_responses(viewer, self.team):
                self.assertEqual(SENSITIVE_FIELDS & response.keys(), set())

    def test_no_secret_value_appears_anywhere_in_any_response(self):
        secret_values = {self.other.password_hash, self.other.mfa_secret,
                         self.other.reset_token, self.other.stripe_customer_id}
        for viewer in self.team:
            text = repr(all_responses(viewer, self.team))
            for value in secret_values:
                self.assertNotIn(value, text)

    def test_teammate_sees_only_public_fields(self):
        response = get_user_response(self.member, self.other)
        self.assertEqual(tuple(response), PUBLIC_FIELDS)

    def test_user_sees_own_email_and_role(self):
        response = get_user_response(self.member, self.member)
        self.assertEqual(response["email"], self.member.email)
        self.assertEqual(response["role"], "member")

    def test_teammate_does_not_see_email(self):
        self.assertNotIn("email", get_user_response(self.member, self.other))

    def test_admin_sees_last_login_ip_but_no_credentials(self):
        response = get_user_response(self.admin, self.other)
        self.assertEqual(response["last_login_ip"], "203.0.113.7")
        self.assertNotIn("password_hash", response)

    def test_team_list_uses_the_same_rules_as_single_lookup(self):
        listed = list_team_response(self.member, self.team)
        single = [get_user_response(self.member, user) for user in self.team]
        self.assertEqual(listed, single)

    def test_response_keys_are_exactly_the_allowlist(self):
        for audience, allowed in ALLOWED_FIELDS.items():
            self.assertEqual(tuple(serialize_user(self.other, audience)), allowed)


class FixAllowlistGuard(unittest.TestCase):
    def test_allowlist_naming_a_sensitive_field_is_refused(self):
        bad = {Audience.ADMIN: ("user_id", "mfa_secret")}
        with self.assertRaises(ValueError):
            check_allowlists(bad)

    def test_allowlist_naming_an_unknown_field_is_refused(self):
        bad = {Audience.PUBLIC: ("user_id", "displayname")}
        with self.assertRaises(ValueError):
            check_allowlists(bad)

    def test_shipped_allowlists_pass_the_guard(self):
        check_allowlists()


if __name__ == "__main__":
    unittest.main()
