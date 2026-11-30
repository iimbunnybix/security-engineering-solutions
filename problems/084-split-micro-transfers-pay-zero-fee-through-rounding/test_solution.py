import unittest
from datetime import date
from decimal import Decimal

from solution import (MAX_TRANSFERS_PER_DAY, MINIMUM_FEE, TransferRejected, TransferService,
                      naive_fee, total_fee_for_split, transfer_fee)

TODAY = date(2026, 11, 30)
THOUSAND = Decimal("1000.00")


class ReproduceProblem(unittest.TestCase):
    def test_half_unit_transfer_has_zero_fee(self):
        self.assertEqual(naive_fee(Decimal("0.50")), Decimal("0.00"))

    def test_splitting_1000_into_2000_transfers_pays_no_fee(self):
        self.assertEqual(naive_fee(THOUSAND), Decimal("10.00"))
        self.assertEqual(total_fee_for_split(THOUSAND, 2000, naive_fee), Decimal("0.00"))


class FixFeeRounding(unittest.TestCase):
    def test_small_transfer_pays_the_minimum_fee(self):
        self.assertEqual(transfer_fee(Decimal("0.50")), MINIMUM_FEE)

    def test_fraction_of_a_cent_is_rounded_up(self):
        # 1% of 12.34 is 0.1234 -> 0.13
        self.assertEqual(transfer_fee(Decimal("12.34")), Decimal("0.13"))

    def test_large_transfer_fee_is_unchanged(self):
        self.assertEqual(transfer_fee(THOUSAND), Decimal("10.00"))

    def test_splitting_never_pays_less_than_one_transfer(self):
        single = transfer_fee(THOUSAND)
        for pieces in (2, 7, 100, 2000):
            self.assertGreaterEqual(total_fee_for_split(THOUSAND, pieces, transfer_fee), single)

    def test_sub_cent_amount_is_rejected(self):
        with self.assertRaises(TransferRejected):
            transfer_fee(Decimal("0.005"))

    def test_zero_negative_and_nan_amounts_are_rejected(self):
        for amount in (Decimal("0"), Decimal("-5.00"), Decimal("NaN"), Decimal("Infinity")):
            with self.assertRaises(TransferRejected):
                transfer_fee(amount)


class FixDailyLimit(unittest.TestCase):
    def test_transfers_over_the_daily_limit_are_rejected(self):
        service = TransferService()
        for _ in range(MAX_TRANSFERS_PER_DAY):
            service.send("acct-1", Decimal("0.50"), TODAY)
        with self.assertRaises(TransferRejected):
            service.send("acct-1", Decimal("0.50"), TODAY)

    def test_limit_is_per_account(self):
        service = TransferService(max_per_day=1)
        service.send("acct-1", Decimal("5.00"), TODAY)
        self.assertEqual(service.send("acct-2", Decimal("5.00"), TODAY), MINIMUM_FEE)

    def test_limit_resets_the_next_day(self):
        service = TransferService(max_per_day=1)
        service.send("acct-1", Decimal("5.00"), TODAY)
        service.send("acct-1", Decimal("5.00"), date(2026, 12, 1))
        self.assertEqual(service.fees_collected, 2 * MINIMUM_FEE)

    def test_rejected_transfer_is_not_counted(self):
        service = TransferService(max_per_day=1)
        with self.assertRaises(TransferRejected):
            service.send("acct-1", Decimal("0.001"), TODAY)
        self.assertEqual(service.send("acct-1", Decimal("5.00"), TODAY), MINIMUM_FEE)


if __name__ == "__main__":
    unittest.main()
