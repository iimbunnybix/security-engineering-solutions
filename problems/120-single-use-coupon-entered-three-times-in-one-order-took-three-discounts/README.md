# 120 · Single-use coupon entered three times in one order took three discounts

## Problem
An online fashion shop sends every new subscriber a single-use coupon worth 20 EUR. The
checkout API takes a list of coupon codes, because loyalty and free-shipping coupons can be
combined. The web shop only ever sends one code per coupon box.

A finance analyst noticed orders where the discount was a multiple of 20 EUR and some
where the customer paid almost nothing. The checkout request had been edited (with the
browser's developer tools) to send `["WELCOME20", "WELCOME20", "WELCOME20"]`. A recipe for
it was being shared on a bargain forum.

In the tests a 75.00 EUR order with the code three times costs 15.00 EUR, and with four
copies the total is **-5.00 EUR**.

## Root cause
The checks answered the question "has this coupon been used in a **previous** order?":

1. for each listed code, look it up and check it is not in the redeemed set;
2. subtract its value;
3. after the order, mark the codes redeemed.

Within one request the coupon is not redeemed yet, so all three copies pass step 1. The
rules "single use" and "cannot be combined" only existed in the web shop's user interface,
and the API trusted the client to respect them. Nothing capped the discount at the order
total either.

## Solution
The API enforces the rules itself, on the whole list, before anything is applied:

- **Normalise** every code (Unicode NFKC, trim, upper case), so `WELCOME20`, ` welcome20 `
  and the full-width `ＷＥＬＣＯＭＥ２０` are the same coupon. Duplicate detection only
  works after normalisation.
- **Reject repeats** within the order instead of silently dropping them, so tampering is
  visible in logs.
- **Stacking:** a non-stackable coupon must be the only coupon on the order.
- **Redeem with check-and-set** (`redeem_once`). In a database this is
  `UPDATE coupons SET redeemed_at = now() WHERE code = ? AND redeemed_at IS NULL` and checking
  that one row changed. If one coupon was taken by a parallel checkout in the meantime, the
  coupons already redeemed by this order are released again.
- **Cap** the result at zero: coupons reduce the price, they never create a credit.

A rejected order leaves its coupons unused, so an honest mistake does not burn the coupon.

## Trade-offs
- Redeeming before payment means a failed payment must release the coupon, or the customer
  loses it. Alternatively reserve the coupon for a few minutes and confirm it when payment
  succeeds.
- Rejecting the whole order on a duplicate is strict. Some shops drop the duplicate and
  continue; that is safe too as long as duplicates are counted after normalisation.
- Single-use per **code** does not stop one person from collecting many codes with many email
  addresses. That needs rate limits on sign-up and per-customer or per-payment-card limits.
- This is the same lesson as trusting client prices: every business rule shown in the user
  interface must be enforced again on the server.

## Run
```bash
python -m unittest -v test_solution.py
```
