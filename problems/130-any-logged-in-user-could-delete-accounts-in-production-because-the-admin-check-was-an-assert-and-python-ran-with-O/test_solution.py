import subprocess
import sys
import unittest
from pathlib import Path

from solution import (AccountStore, PermissionDenied, User, delete_account, naive_delete_account,
                      require_admin)

HERE = Path(__file__).resolve().parent
ADMIN = User("u-admin", is_admin=True)
CUSTOMER = User("u-1001")

# Tries to delete an account as a normal customer and prints what happened.
ATTEMPT_AS_CUSTOMER = """
from solution import AccountStore, User, {handler}
store = AccountStore({{"acct-victim"}})
try:
    {handler}(store, User("u-1001"), "acct-victim")
except Exception as error:
    print("refused", type(error).__name__)
else:
    print("deleted" if "acct-victim" not in store.accounts else "kept")
"""


def run_python(handler: str, optimize: bool) -> str:
    """Run the attempt in a fresh interpreter, with or without -O, and return its output."""
    command = [sys.executable]
    if optimize:
        command.append("-O")
    command += ["-c", ATTEMPT_AS_CUSTOMER.format(handler=handler)]
    result = subprocess.run(command, cwd=HERE, capture_output=True, text=True, timeout=30,
                            env={"PYTHONDONTWRITEBYTECODE": "1"})
    return result.stdout.strip()


def store_with_victim() -> AccountStore:
    return AccountStore({"acct-victim"})


class ReproduceProblem(unittest.TestCase):
    def test_assert_check_refuses_customers_without_optimisation(self):
        self.assertEqual(run_python("naive_delete_account", optimize=False), "refused AssertionError")

    def test_assert_check_disappears_under_python_O(self):
        self.assertEqual(run_python("naive_delete_account", optimize=True), "deleted")


class FixExplicitCheck(unittest.TestCase):
    def test_customer_is_refused_under_python_O(self):
        self.assertEqual(run_python("delete_account", optimize=True), "refused PermissionDenied")

    def test_customer_is_refused_without_optimisation(self):
        self.assertEqual(run_python("delete_account", optimize=False), "refused PermissionDenied")

    def test_customer_attempt_leaves_the_account(self):
        store = store_with_victim()
        with self.assertRaises(PermissionDenied):
            delete_account(store, CUSTOMER, "acct-victim")
        self.assertIn("acct-victim", store.accounts)

    def test_admin_can_delete(self):
        store = store_with_victim()
        delete_account(store, ADMIN, "acct-victim")
        self.assertNotIn("acct-victim", store.accounts)

    def test_permission_denied_is_not_an_assertion_error(self):
        self.assertFalse(issubclass(PermissionDenied, AssertionError))

    def test_require_admin_names_the_user(self):
        with self.assertRaisesRegex(PermissionDenied, "u-1001"):
            require_admin(CUSTOMER)


class OriginalStillWorksForAdmins(unittest.TestCase):
    def test_admin_can_delete_with_the_original_handler(self):
        store = store_with_victim()
        naive_delete_account(store, ADMIN, "acct-victim")
        self.assertNotIn("acct-victim", store.accounts)


if __name__ == "__main__":
    unittest.main()
