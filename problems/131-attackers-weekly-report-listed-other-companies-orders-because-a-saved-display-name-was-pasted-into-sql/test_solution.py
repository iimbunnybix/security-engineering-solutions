import sqlite3
import unittest

from solution import (add_order, create_database, load_user, naive_weekly_report,
                      register_user, weekly_report)

ATTACKER_NAME = "x' OR '1'='1"


def build_shop() -> tuple[sqlite3.Connection, dict[str, int]]:
    """Two companies with honest customers, plus an attacker signed up at a third."""
    connection = create_database()
    users = {
        "alice": register_user(connection, "acme", "Alice"),
        "bob": register_user(connection, "globex", "Bob"),
        "attacker": register_user(connection, "evilcorp", ATTACKER_NAME),
    }
    add_order(connection, users["alice"], 12_000)
    add_order(connection, users["alice"], 3_500)
    add_order(connection, users["bob"], 99_900)
    add_order(connection, users["attacker"], 100)
    return connection, users


def tenants_in(rows) -> set[str]:
    return {row.tenant_id for row in rows}


class ReproduceProblem(unittest.TestCase):
    def test_signup_stores_the_payload_without_any_error(self):
        connection, users = build_shop()
        self.assertEqual(load_user(connection, users["attacker"]), ("evilcorp", ATTACKER_NAME))

    def test_attackers_report_contains_every_companys_orders(self):
        connection, users = build_shop()
        rows = naive_weekly_report(connection, users["attacker"])
        self.assertEqual(len(rows), 4)
        self.assertEqual(tenants_in(rows), {"acme", "globex", "evilcorp"})

    def test_honest_users_report_looks_correct_so_tests_did_not_catch_it(self):
        connection, users = build_shop()
        rows = naive_weekly_report(connection, users["alice"])
        self.assertEqual([row.amount_cents for row in rows], [12_000, 3_500])


class FixParameterizedSecondQuery(unittest.TestCase):
    def test_attacker_sees_only_their_own_order(self):
        connection, users = build_shop()
        rows = weekly_report(connection, users["attacker"])
        self.assertEqual([(row.tenant_id, row.amount_cents) for row in rows],
                         [("evilcorp", 100)])

    def test_honest_user_still_gets_their_orders(self):
        connection, users = build_shop()
        rows = weekly_report(connection, users["alice"])
        self.assertEqual([row.amount_cents for row in rows], [12_000, 3_500])

    def test_name_with_apostrophe_works_instead_of_crashing(self):
        connection = create_database()
        user_id = register_user(connection, "acme", "Seán O'Brien")
        add_order(connection, user_id, 4_200)
        self.assertEqual([row.amount_cents for row in weekly_report(connection, user_id)], [4_200])
        with self.assertRaises(sqlite3.OperationalError):
            naive_weekly_report(connection, user_id)

    def test_stored_name_round_trips_unchanged(self):
        connection, users = build_shop()
        _tenant, stored_name = load_user(connection, users["attacker"])
        self.assertEqual(stored_name, ATTACKER_NAME)

    def test_same_name_in_same_company_does_not_share_reports(self):
        connection = create_database()
        first = register_user(connection, "acme", "Sam")
        second = register_user(connection, "acme", "Sam")
        add_order(connection, first, 1_000)
        add_order(connection, second, 2_000)
        self.assertEqual([row.amount_cents for row in weekly_report(connection, first)], [1_000])

    def test_user_without_orders_gets_empty_report(self):
        connection = create_database()
        user_id = register_user(connection, "acme", "New Customer")
        self.assertEqual(weekly_report(connection, user_id), [])

    def test_unknown_user_is_rejected(self):
        connection = create_database()
        with self.assertRaises(KeyError):
            weekly_report(connection, 42)


if __name__ == "__main__":
    unittest.main()
