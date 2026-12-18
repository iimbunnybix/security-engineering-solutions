import unittest
from decimal import Decimal

from solution import (Coupon, CouponRejected, CouponStore, apply_coupons,
                      naive_apply_coupons, normalise_code)

ORDER_TOTAL = Decimal("75.00")
WELCOME = Coupon("WELCOME20", Decimal("20.00"))
SHIPPING = Coupon("FREESHIP", Decimal("5.00"), stackable=True)
LOYALTY = Coupon("LOYAL10", Decimal("10.00"), stackable=True)


def new_store() -> CouponStore:
    coupons = {coupon.code: coupon for coupon in (WELCOME, SHIPPING, LOYALTY)}
    return CouponStore(coupons)


class StoreWhereAnotherCheckoutWins(CouponStore):
    """Fake store: a parallel checkout redeems LOYAL10 between our lookup and our redeem."""

    def redeem_once(self, code: str) -> bool:
        if code == "LOYAL10":
            self.redeemed.add(code)
            return False
        return super().redeem_once(code)


class ReproduceProblem(unittest.TestCase):
    def test_same_coupon_three_times_takes_three_discounts(self):
        total = naive_apply_coupons(ORDER_TOTAL, ["WELCOME20"] * 3, new_store())
        self.assertEqual(total, Decimal("15.00"))

    def test_enough_copies_make_the_order_total_negative(self):
        total = naive_apply_coupons(ORDER_TOTAL, ["WELCOME20"] * 4, new_store())
        self.assertEqual(total, Decimal("-5.00"))


class FixOneUsePerOrder(unittest.TestCase):
    def test_single_coupon_is_applied_once(self):
        self.assertEqual(apply_coupons(ORDER_TOTAL, ["WELCOME20"], new_store()), Decimal("55.00"))

    def test_repeated_coupon_is_rejected(self):
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20"] * 3, new_store())

    def test_repeat_with_different_case_and_spaces_is_rejected(self):
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20", " welcome20 "], new_store())

    def test_full_width_characters_count_as_the_same_code(self):
        full_width = "ＷＥＬＣＯＭＥ２０"
        self.assertEqual(normalise_code(full_width), "WELCOME20")
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20", full_width], new_store())

    def test_rejected_order_does_not_use_up_the_coupon(self):
        store = new_store()
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20"] * 2, store)
        self.assertEqual(apply_coupons(ORDER_TOTAL, ["WELCOME20"], store), Decimal("55.00"))

    def test_coupon_cannot_be_used_in_a_second_order(self):
        store = new_store()
        apply_coupons(ORDER_TOTAL, ["WELCOME20"], store)
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20"], store)

    def test_exclusive_coupon_cannot_be_combined(self):
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["WELCOME20", "FREESHIP"], new_store())

    def test_stackable_coupons_combine(self):
        total = apply_coupons(ORDER_TOTAL, ["FREESHIP", "LOYAL10"], new_store())
        self.assertEqual(total, Decimal("60.00"))

    def test_discount_never_goes_below_zero(self):
        total = apply_coupons(Decimal("12.00"), ["FREESHIP", "LOYAL10"], new_store())
        self.assertEqual(total, Decimal("0.00"))

    def test_coupon_used_meanwhile_releases_the_others(self):
        store = StoreWhereAnotherCheckoutWins(new_store().coupons)
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["FREESHIP", "LOYAL10"], store)
        self.assertNotIn("FREESHIP", store.redeemed)

    def test_unknown_code_is_rejected(self):
        with self.assertRaises(CouponRejected):
            apply_coupons(ORDER_TOTAL, ["FREEMONEY"], new_store())


if __name__ == "__main__":
    unittest.main()
