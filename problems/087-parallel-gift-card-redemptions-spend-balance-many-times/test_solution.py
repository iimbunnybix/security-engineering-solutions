import threading
import unittest

from solution import GiftCardStore, RedemptionError, naive_redeem, redeem

CARD = "GIFT-0001"
FIFTY_DOLLARS = 5000
PARALLEL_REQUESTS = 10


class SimultaneousReadStore(GiftCardStore):
    """Makes every request finish its read before any request writes.

    This reproduces the timing of ten requests arriving in the same
    millisecond, deterministically, instead of hoping threads interleave.
    """

    def __init__(self, balances_in_cents: dict[str, int], parties: int) -> None:
        super().__init__(balances_in_cents)
        self._all_have_read = threading.Barrier(parties, timeout=5)

    def read_balance(self, code: str) -> int:
        balance = super().read_balance(code)
        self._all_have_read.wait()
        return balance


def fire_in_parallel(redeem_function, store: GiftCardStore, amount: int) -> list[str]:
    """Run PARALLEL_REQUESTS redemptions at once and return each outcome."""
    outcomes: list[str] = []
    outcomes_lock = threading.Lock()

    def one_request() -> None:
        try:
            redeem_function(store, CARD, amount)
            result = "ok"
        except RedemptionError:
            result = "rejected"
        with outcomes_lock:
            outcomes.append(result)

    threads = [threading.Thread(target=one_request) for _ in range(PARALLEL_REQUESTS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return outcomes


class ReproduceProblem(unittest.TestCase):
    def test_ten_parallel_requests_all_spend_the_same_fifty_dollars(self):
        store = SimultaneousReadStore({CARD: FIFTY_DOLLARS}, PARALLEL_REQUESTS)
        outcomes = fire_in_parallel(naive_redeem, store, FIFTY_DOLLARS)
        self.assertEqual(outcomes.count("ok"), PARALLEL_REQUESTS)
        honoured = sum(amount for _, amount in store.successful_redemptions)
        self.assertEqual(honoured, 50000)


class FixAtomicRedemption(unittest.TestCase):
    def test_only_one_of_ten_parallel_requests_succeeds(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        outcomes = fire_in_parallel(redeem, store, FIFTY_DOLLARS)
        self.assertEqual(outcomes.count("ok"), 1)
        self.assertEqual(outcomes.count("rejected"), PARALLEL_REQUESTS - 1)

    def test_parallel_partial_redemptions_never_exceed_the_balance(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        outcomes = fire_in_parallel(redeem, store, 1500)
        self.assertEqual(outcomes.count("ok"), 3)
        self.assertEqual(store.read_balance(CARD), 500)

    def test_exact_balance_can_be_spent(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        redeem(store, CARD, FIFTY_DOLLARS)
        self.assertEqual(store.read_balance(CARD), 0)

    def test_amount_above_balance_is_rejected_and_balance_unchanged(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        with self.assertRaises(RedemptionError):
            redeem(store, CARD, FIFTY_DOLLARS + 1)
        self.assertEqual(store.read_balance(CARD), FIFTY_DOLLARS)

    def test_negative_amount_cannot_top_up_the_card(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        with self.assertRaises(RedemptionError):
            redeem(store, CARD, -1000)
        self.assertEqual(store.read_balance(CARD), FIFTY_DOLLARS)

    def test_zero_and_fractional_amounts_are_rejected(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        for bad_amount in (0, 12.5, True):
            with self.subTest(amount=bad_amount):
                with self.assertRaises(RedemptionError):
                    redeem(store, CARD, bad_amount)

    def test_unknown_card_is_rejected(self):
        store = GiftCardStore({CARD: FIFTY_DOLLARS})
        with self.assertRaises(RedemptionError):
            redeem(store, "GIFT-9999", 100)


if __name__ == "__main__":
    unittest.main()
