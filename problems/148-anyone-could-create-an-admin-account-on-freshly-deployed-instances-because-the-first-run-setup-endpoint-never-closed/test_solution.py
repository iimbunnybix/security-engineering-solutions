import threading
import unittest

from solution import InvalidSetupToken, SetupClosed, SetupGate, UserStore, naive_setup


class ConsoleCapture:
    """Stands in for the operator's terminal and keeps what was printed."""

    def __init__(self) -> None:
        self.lines: list[str] = []

    def __call__(self, line: str) -> None:
        self.lines.append(line)

    def token(self) -> str:
        return self.lines[-1].rsplit(" ", 1)[-1]


def fresh_install() -> tuple[UserStore, SetupGate, ConsoleCapture]:
    store = UserStore()
    console = ConsoleCapture()
    return store, SetupGate(store, console), console


class ReproduceProblem(unittest.TestCase):
    def test_stranger_creates_an_admin_on_a_fresh_install(self):
        store = UserStore()
        naive_setup(store, "scanner-bot")
        self.assertEqual(store.roles["scanner-bot"], "admin")

    def test_setup_still_works_after_the_owner_finished_it(self):
        store = UserStore()
        naive_setup(store, "owner")
        naive_setup(store, "attacker")
        self.assertEqual(store.roles["attacker"], "admin")


class FixRequiresTheConsoleToken(unittest.TestCase):
    def test_operator_with_console_token_creates_the_first_admin(self):
        store, gate, console = fresh_install()
        gate.create_first_admin(console.token(), "owner")
        self.assertEqual(store.roles, {"owner": "admin"})

    def test_request_without_the_token_is_rejected(self):
        store, gate, _ = fresh_install()
        with self.assertRaises(InvalidSetupToken):
            gate.create_first_admin("", "scanner-bot")
        self.assertFalse(store.has_admin())

    def test_wrong_token_leaves_setup_open_for_the_operator(self):
        store, gate, console = fresh_install()
        with self.assertRaises(InvalidSetupToken):
            gate.create_first_admin("guess", "scanner-bot")
        gate.create_first_admin(console.token(), "owner")
        self.assertEqual(store.roles, {"owner": "admin"})

    def test_each_install_gets_a_different_token(self):
        _, _, first = fresh_install()
        _, _, second = fresh_install()
        self.assertNotEqual(first.token(), second.token())


class FixClosesSetupForGood(unittest.TestCase):
    def test_token_cannot_be_reused_after_setup(self):
        store, gate, console = fresh_install()
        token = console.token()
        gate.create_first_admin(token, "owner")
        with self.assertRaises(SetupClosed):
            gate.create_first_admin(token, "attacker")
        self.assertNotIn("attacker", store.roles)
        self.assertFalse(gate.is_open)

    def test_instance_that_already_has_an_admin_starts_closed(self):
        store = UserStore({"owner": "admin"})
        console = ConsoleCapture()
        gate = SetupGate(store, console)
        self.assertFalse(gate.is_open)
        self.assertEqual(console.lines, [])
        with self.assertRaises(SetupClosed):
            gate.create_first_admin("anything", "attacker")

    def test_concurrent_setup_requests_create_exactly_one_admin(self):
        store, gate, console = fresh_install()
        token = console.token()
        start = threading.Barrier(8)
        outcomes: list[str] = []

        def attempt(index: int) -> None:
            start.wait()
            try:
                gate.create_first_admin(token, f"admin-{index}")
                outcomes.append("created")
            except SetupClosed:
                outcomes.append("closed")

        threads = [threading.Thread(target=attempt, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(outcomes.count("created"), 1)
        self.assertEqual(list(store.roles.values()), ["admin"])


if __name__ == "__main__":
    unittest.main()
