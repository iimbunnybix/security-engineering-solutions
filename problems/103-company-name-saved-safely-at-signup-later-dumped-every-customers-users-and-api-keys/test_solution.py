import sqlite3
import unittest

from solution import (UnsafeQuery, add_api_key, connect, naive_team_members,
                      register_user, run_query, team_members)

# Payloads an attacker types into the "Company name" field at signup.
WIDEN_FILTER = "x' OR '1'='1"
STEAL_KEYS = "x' UNION SELECT secret FROM api_keys --"


def fake_secret(owner: str) -> str:
    """Built at runtime so no key-shaped literal sits in the repository."""
    return "-".join(["test", "key", owner])


class Workspace:
    """Two real customers with API keys, plus helpers to add an attacker."""

    def __init__(self) -> None:
        self.connection = connect()
        alice = register_user(self.connection, "alice@acme.test", "Acme")
        register_user(self.connection, "bob@acme.test", "Acme")
        carol = register_user(self.connection, "carol@globex.test", "Globex")
        add_api_key(self.connection, alice, fake_secret("alice"))
        add_api_key(self.connection, carol, fake_secret("carol"))

    def attacker(self, company: str) -> int:
        return register_user(self.connection, "mallory@evil.test", company)


class ReproduceProblem(unittest.TestCase):
    def test_signup_stores_the_payload_as_plain_text(self):
        workspace = Workspace()
        attacker_id = workspace.attacker(WIDEN_FILTER)
        stored = workspace.connection.execute(
            "SELECT company FROM users WHERE id = ?", (attacker_id,)).fetchone()[0]
        self.assertEqual(stored, WIDEN_FILTER)

    def test_stored_payload_lists_every_customers_users(self):
        workspace = Workspace()
        emails = naive_team_members(workspace.connection, workspace.attacker(WIDEN_FILTER))
        self.assertIn("carol@globex.test", emails)
        self.assertEqual(len(emails), 4)

    def test_stored_payload_dumps_api_keys(self):
        workspace = Workspace()
        rows = naive_team_members(workspace.connection, workspace.attacker(STEAL_KEYS))
        self.assertIn(fake_secret("carol"), rows)

    def test_legitimate_apostrophe_breaks_the_page(self):
        workspace = Workspace()
        user_id = register_user(workspace.connection, "tim@oreilly.test", "O'Reilly Media")
        with self.assertRaises(sqlite3.OperationalError):
            naive_team_members(workspace.connection, user_id)


class FixTeamMembers(unittest.TestCase):
    def test_widening_payload_matches_only_itself(self):
        workspace = Workspace()
        emails = team_members(workspace.connection, workspace.attacker(WIDEN_FILTER))
        self.assertEqual(emails, ["mallory@evil.test"])

    def test_union_payload_returns_no_keys(self):
        workspace = Workspace()
        rows = team_members(workspace.connection, workspace.attacker(STEAL_KEYS))
        self.assertEqual(rows, ["mallory@evil.test"])

    def test_normal_team_page_still_works(self):
        workspace = Workspace()
        self.assertEqual(team_members(workspace.connection, 1),
                         ["alice@acme.test", "bob@acme.test"])

    def test_company_with_apostrophe_works(self):
        workspace = Workspace()
        user_id = register_user(workspace.connection, "tim@oreilly.test", "O'Reilly Media")
        self.assertEqual(team_members(workspace.connection, user_id), ["tim@oreilly.test"])

    def test_query_helper_rejects_string_built_sql(self):
        workspace = Workspace()
        with self.assertRaises(UnsafeQuery):
            run_query(workspace.connection,
                      "SELECT email FROM users WHERE company = 'Acme'", ())

    def test_unknown_user_raises(self):
        with self.assertRaises(LookupError):
            team_members(Workspace().connection, 999)


if __name__ == "__main__":
    unittest.main()
