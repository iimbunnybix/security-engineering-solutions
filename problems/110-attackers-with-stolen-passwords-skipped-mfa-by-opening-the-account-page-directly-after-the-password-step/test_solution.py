import secrets
import unittest

from solution import (HTTP_OK, HTTP_UNAUTHORIZED, MFA_PENDING_TTL_SECONDS, FakeClock, NaiveAuth,
                      Session, TwoStepAuth, make_user)

PASSWORD = "correct horse battery staple"


def new_code() -> str:
    """A fresh six-digit code, built at runtime."""
    return f"{secrets.randbelow(10**6):06d}"


def users_with_mfa() -> dict:
    """Two users, each with their own second-factor code."""
    return {"alice": make_user("alice", PASSWORD, new_code()),
            "bob": make_user("bob", PASSWORD + " bob", new_code())}


def fixed_auth() -> TwoStepAuth:
    return TwoStepAuth(users_with_mfa(), FakeClock())


class ReproduceProblem(unittest.TestCase):
    def test_account_is_readable_right_after_the_password_step(self):
        auth = NaiveAuth(users_with_mfa())
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        self.assertEqual(auth.get_account(session), {"status": HTTP_OK, "account": "alice"})


class FixTwoStepSession(unittest.TestCase):
    def test_account_is_refused_after_only_the_password_step(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        self.assertEqual(auth.get_account(session)["status"], HTTP_UNAUTHORIZED)

    def test_correct_code_gives_a_logged_in_session(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        _, logged_in = auth.submit_mfa(session, auth.users["alice"].mfa_code)
        self.assertEqual(auth.get_account(logged_in), {"status": HTTP_OK, "account": "alice"})

    def test_session_id_changes_when_login_completes(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        _, logged_in = auth.submit_mfa(session, auth.users["alice"].mfa_code)
        self.assertNotEqual(logged_in.session_id, session.session_id)
        self.assertEqual(session.data, {})

    def test_wrong_code_is_rejected(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        wrong = "000000" if auth.users["alice"].mfa_code != "000000" else "111111"
        response, same = auth.submit_mfa(session, wrong)
        self.assertEqual(response["status"], HTTP_UNAUTHORIZED)
        self.assertEqual(auth.get_account(same)["status"], HTTP_UNAUTHORIZED)

    def test_attackers_own_code_cannot_finish_the_victims_login(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        bobs_code = auth.users["bob"].mfa_code
        if bobs_code == auth.users["alice"].mfa_code:
            self.skipTest("random codes collided")
        response, _ = auth.submit_mfa(session, bobs_code)
        self.assertEqual(response["status"], HTTP_UNAUTHORIZED)

    def test_mfa_without_a_password_step_is_rejected(self):
        auth = fixed_auth()
        response, _ = auth.submit_mfa(Session(), auth.users["alice"].mfa_code)
        self.assertEqual(response["status"], HTTP_UNAUTHORIZED)

    def test_pending_mfa_expires(self):
        auth = fixed_auth()
        session = Session()
        auth.submit_password(session, "alice", PASSWORD)
        auth.clock.now += MFA_PENDING_TTL_SECONDS + 1
        response, _ = auth.submit_mfa(session, auth.users["alice"].mfa_code)
        self.assertEqual(response["status"], HTTP_UNAUTHORIZED)

    def test_wrong_password_creates_no_pending_state(self):
        auth = fixed_auth()
        session = Session()
        self.assertEqual(auth.submit_password(session, "alice", "nope")["status"], HTTP_UNAUTHORIZED)
        self.assertEqual(session.data, {})


if __name__ == "__main__":
    unittest.main()
