import unittest

from solution import (HTTP_BAD_REQUEST, HTTP_FORBIDDEN, HTTP_NOT_FOUND, HTTP_OK,
                      AccountStore, Request, naive_update_address, update_address)

ATTACKER = "user-mallory"
VICTIM = "user-alice"
ATTACKER_ACCOUNT = "acct-100"
VICTIM_ACCOUNT = "acct-200"
VICTIM_HOME = "12 Rose Lane"
DROP_ADDRESS = "Unit 9, Dock Road"


def make_store() -> AccountStore:
    store = AccountStore()
    store.add(ATTACKER_ACCOUNT, ATTACKER, "1 Elm Street")
    store.add(VICTIM_ACCOUNT, VICTIM, VICTIM_HOME)
    return store


def mixed_ids_attack() -> Request:
    """Own account in the URL (passes the check), victim's account in the body."""
    return Request(user_id=ATTACKER, path_params={"account_id": ATTACKER_ACCOUNT},
                   body={"account_id": VICTIM_ACCOUNT, "address": DROP_ADDRESS})


class ReproduceProblem(unittest.TestCase):
    def test_mixed_ids_pass_the_permission_check(self):
        self.assertEqual(naive_update_address(make_store(), mixed_ids_attack()).status, HTTP_OK)

    def test_victims_address_is_overwritten(self):
        store = make_store()
        naive_update_address(store, mixed_ids_attack())
        self.assertEqual(store.address_by_account[VICTIM_ACCOUNT], DROP_ADDRESS)

    def test_direct_attack_on_the_url_is_blocked(self):
        # The check itself works; it just guards a different id than the one written.
        request = Request(ATTACKER, {"account_id": VICTIM_ACCOUNT},
                          {"account_id": VICTIM_ACCOUNT, "address": DROP_ADDRESS})
        self.assertEqual(naive_update_address(make_store(), request).status, HTTP_FORBIDDEN)


class FixAuthorizesTheIdItWrites(unittest.TestCase):
    def test_mixed_ids_are_rejected(self):
        response = update_address(make_store(), mixed_ids_attack())
        self.assertEqual(response.status, HTTP_BAD_REQUEST)

    def test_victims_address_is_untouched_after_the_attack(self):
        store = make_store()
        update_address(store, mixed_ids_attack())
        self.assertEqual(store.address_by_account[VICTIM_ACCOUNT], VICTIM_HOME)

    def test_owner_can_update_with_matching_body_id(self):
        store = make_store()
        request = Request(VICTIM, {"account_id": VICTIM_ACCOUNT},
                          {"account_id": VICTIM_ACCOUNT, "address": "3 Oak Road"})
        self.assertEqual(update_address(store, request).status, HTTP_OK)
        self.assertEqual(store.address_by_account[VICTIM_ACCOUNT], "3 Oak Road")

    def test_owner_can_update_without_an_id_in_the_body(self):
        store = make_store()
        request = Request(VICTIM, {"account_id": VICTIM_ACCOUNT}, {"address": "3 Oak Road"})
        self.assertEqual(update_address(store, request).status, HTTP_OK)

    def test_numeric_body_id_equal_to_url_id_is_accepted(self):
        store = AccountStore()
        store.add("42", VICTIM, VICTIM_HOME)
        request = Request(VICTIM, {"account_id": "42"}, {"account_id": 42, "address": "3 Oak Road"})
        self.assertEqual(update_address(store, request).status, HTTP_OK)

    def test_someone_elses_account_in_the_url_is_forbidden(self):
        request = Request(ATTACKER, {"account_id": VICTIM_ACCOUNT}, {"address": DROP_ADDRESS})
        self.assertEqual(update_address(make_store(), request).status, HTTP_FORBIDDEN)

    def test_unknown_account_is_not_found(self):
        request = Request(ATTACKER, {"account_id": "acct-999"}, {"address": DROP_ADDRESS})
        self.assertEqual(update_address(make_store(), request).status, HTTP_NOT_FOUND)

    def test_missing_or_blank_address_is_rejected(self):
        for body in ({}, {"address": "  "}, {"address": 7}):
            request = Request(VICTIM, {"account_id": VICTIM_ACCOUNT}, body)
            self.assertEqual(update_address(make_store(), request).status, HTTP_BAD_REQUEST)


if __name__ == "__main__":
    unittest.main()
