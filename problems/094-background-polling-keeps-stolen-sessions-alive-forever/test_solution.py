import unittest

from solution import (BACKGROUND_HEADER, IDLE_TIMEOUT_SECONDS, MAX_SESSION_AGE_SECONDS,
                      SECONDS_PER_HOUR, SECONDS_PER_MINUTE, FakeClock, NaiveSessionStore,
                      Request, SessionStore, is_background_request)

SESSION_ID = "session-under-test"
POLL_INTERVAL_SECONDS = 60
ONE_WEEK_SECONDS = 7 * 24 * SECONDS_PER_HOUR


def poll() -> Request:
    """The SPA's timer-driven notification poll."""
    return Request(SESSION_ID, "/api/notifications", {})


def click(path: str = "/api/projects") -> Request:
    """A request caused by the user doing something."""
    return Request(SESSION_ID, path, {})


def last_success(store, clock: FakeClock, request: Request, every: int, duration: int) -> float:
    """Send ``request`` every ``every`` seconds; return the last time it worked."""
    last_ok = clock.now
    end = clock.now + duration
    while clock.now < end:
        clock.advance(every)
        if store.authenticate(request) is None:
            break
        last_ok = clock.now
    return last_ok


class ReproduceProblem(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = NaiveSessionStore(self.clock)
        self.store.login(SESSION_ID, "alice")

    def test_open_tab_polling_keeps_the_session_alive_for_a_week(self):
        last_ok = last_success(self.store, self.clock, poll(), POLL_INTERVAL_SECONDS,
                               ONE_WEEK_SECONDS)
        self.assertEqual(last_ok, ONE_WEEK_SECONDS)

    def test_stolen_cookie_replayed_by_a_script_never_expires(self):
        last_ok = last_success(self.store, self.clock, click(), 25 * SECONDS_PER_MINUTE,
                               ONE_WEEK_SECONDS)
        self.assertGreaterEqual(last_ok, ONE_WEEK_SECONDS)


class FixBackgroundRequestsDoNotExtend(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = SessionStore(self.clock)
        self.store.login(SESSION_ID, "alice")

    def test_polling_tab_expires_after_the_idle_timeout(self):
        last_ok = last_success(self.store, self.clock, poll(), POLL_INTERVAL_SECONDS,
                               ONE_WEEK_SECONDS)
        self.assertEqual(last_ok, IDLE_TIMEOUT_SECONDS - POLL_INTERVAL_SECONDS)

    def test_poll_is_still_answered_while_the_session_is_valid(self):
        self.clock.advance(5 * SECONDS_PER_MINUTE)
        self.assertEqual(self.store.authenticate(poll()), "alice")

    def test_user_click_extends_the_idle_timer(self):
        self.clock.advance(IDLE_TIMEOUT_SECONDS - 1)
        self.store.authenticate(click())
        self.clock.advance(IDLE_TIMEOUT_SECONDS - 1)
        self.assertEqual(self.store.authenticate(click()), "alice")

    def test_header_marks_any_path_as_background(self):
        autosave = Request(SESSION_ID, "/api/drafts", {BACKGROUND_HEADER: "1"})
        self.assertTrue(is_background_request(autosave))
        self.clock.advance(IDLE_TIMEOUT_SECONDS - 1)
        self.store.authenticate(autosave)
        self.clock.advance(1)
        self.assertIsNone(self.store.authenticate(click()))

    def test_ordinary_request_is_not_background(self):
        self.assertFalse(is_background_request(click()))


class FixAbsoluteLifetime(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.store = SessionStore(self.clock)
        self.store.login(SESSION_ID, "alice")

    def test_active_user_is_logged_out_at_the_maximum_age(self):
        last_ok = last_success(self.store, self.clock, click(), 10 * SECONDS_PER_MINUTE,
                               ONE_WEEK_SECONDS)
        self.assertLess(last_ok, MAX_SESSION_AGE_SECONDS)
        self.assertEqual(last_ok, MAX_SESSION_AGE_SECONDS - 10 * SECONDS_PER_MINUTE)

    def test_stolen_cookie_replayed_as_clicks_dies_at_the_maximum_age(self):
        last_ok = last_success(self.store, self.clock, click(), 25 * SECONDS_PER_MINUTE,
                               ONE_WEEK_SECONDS)
        self.assertLess(last_ok, MAX_SESSION_AGE_SECONDS)

    def test_session_is_valid_one_second_before_the_maximum_age(self):
        self._stay_active_until(MAX_SESSION_AGE_SECONDS - 1)
        self.assertEqual(self.store.authenticate(click()), "alice")

    def test_session_ends_exactly_at_the_maximum_age(self):
        self._stay_active_until(MAX_SESSION_AGE_SECONDS)
        self.assertIsNone(self.store.authenticate(click()))

    def test_expired_session_cannot_be_revived(self):
        self.clock.advance(IDLE_TIMEOUT_SECONDS)
        self.assertIsNone(self.store.authenticate(click()))
        self.assertIsNone(self.store.seconds_until_expiry(SESSION_ID))

    def test_unknown_session_is_rejected(self):
        self.assertIsNone(self.store.authenticate(Request("nope", "/api/projects", {})))

    def test_time_left_is_the_earlier_of_the_two_deadlines(self):
        self.assertEqual(self.store.seconds_until_expiry(SESSION_ID), IDLE_TIMEOUT_SECONDS)
        self._stay_active_until(MAX_SESSION_AGE_SECONDS - 60)
        self.assertEqual(self.store.seconds_until_expiry(SESSION_ID), 60)

    def _stay_active_until(self, target: float) -> None:
        """Click every 10 minutes, then jump to ``target`` without a request."""
        step = 10 * SECONDS_PER_MINUTE
        while self.clock.now + step < target:
            self.clock.advance(step)
            self.store.authenticate(click())
        self.clock.now = target


if __name__ == "__main__":
    unittest.main()
