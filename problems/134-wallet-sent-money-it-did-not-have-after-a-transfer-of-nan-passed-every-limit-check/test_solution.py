import math
import unittest
from decimal import Decimal

from solution import MAX_TRANSFER, TransferRejected, naive_transfer, transfer


def float_wallets() -> dict[str, float]:
    return {"attacker": 5.0, "attacker-second": 0.0, "cash-out": 0.0}


def decimal_wallets() -> dict[str, Decimal]:
    return {"attacker": Decimal("5.00"), "attacker-second": Decimal("0"),
            "cash-out": Decimal("0")}


class ReproduceProblem(unittest.TestCase):
    def test_nan_transfer_passes_every_check(self):
        wallets = float_wallets()
        naive_transfer(wallets, "attacker", "attacker-second", "NaN")
        self.assertTrue(math.isnan(wallets["attacker"]))

    def test_nan_balance_can_send_money_it_does_not_have(self):
        wallets = float_wallets()
        naive_transfer(wallets, "attacker", "attacker-second", "nan")
        for _ in range(10):
            naive_transfer(wallets, "attacker", "cash-out", "1000")
        self.assertEqual(wallets["cash-out"], 10_000.0)

    def test_ordinary_overdraft_is_still_rejected(self):
        with self.assertRaises(TransferRejected):
            naive_transfer(float_wallets(), "attacker", "cash-out", "6")


class FixParsesMoneyStrictly(unittest.TestCase):
    def test_non_numbers_are_rejected(self):
        for raw in ("NaN", "nan", "-NaN", "sNaN", "Infinity", "-inf", "", "ten", "1,000"):
            with self.subTest(raw=raw), self.assertRaises(TransferRejected):
                transfer(decimal_wallets(), "attacker", "cash-out", raw)

    def test_exponent_notation_is_rejected(self):
        with self.assertRaises(TransferRejected):
            transfer(decimal_wallets(), "attacker", "cash-out", "5e-1")

    def test_fractions_of_a_cent_are_rejected(self):
        with self.assertRaises(TransferRejected):
            transfer(decimal_wallets(), "attacker", "cash-out", "0.005")

    def test_rejected_transfer_leaves_balances_unchanged(self):
        wallets = decimal_wallets()
        with self.assertRaises(TransferRejected):
            transfer(wallets, "attacker", "cash-out", "NaN")
        self.assertEqual(wallets, decimal_wallets())


class FixChecksRangesPositively(unittest.TestCase):
    def test_valid_transfer_moves_exact_amount(self):
        wallets = decimal_wallets()
        transfer(wallets, "attacker", "cash-out", "4.99")
        self.assertEqual(wallets["attacker"], Decimal("0.01"))
        self.assertEqual(wallets["cash-out"], Decimal("4.99"))

    def test_overdraft_is_rejected(self):
        with self.assertRaises(TransferRejected):
            transfer(decimal_wallets(), "attacker", "cash-out", "5.01")

    def test_zero_and_negative_amounts_are_rejected(self):
        for raw in ("0", "-0", "-1"):
            with self.subTest(raw=raw), self.assertRaises(TransferRejected):
                transfer(decimal_wallets(), "attacker", "cash-out", raw)

    def test_limit_is_inclusive(self):
        wallets = {"rich": Decimal("5000"), "other": Decimal("0")}
        transfer(wallets, "rich", "other", str(MAX_TRANSFER))
        with self.assertRaises(TransferRejected):
            transfer(wallets, "rich", "other", "1000.01")

    def test_transfer_to_self_is_rejected(self):
        with self.assertRaises(TransferRejected):
            transfer(decimal_wallets(), "attacker", "attacker", "1")


if __name__ == "__main__":
    unittest.main()
