# 087 · One $50 gift card paid for $500 of headphones when ten checkout requests hit at once

## Problem
An electronics web shop sells digital gift cards. Finance noticed that a
batch of $50 cards had been redeemed for far more than their face value:
one card paid for ten $50 orders placed within the same second, and the card
balance in the admin panel showed a normal $0. The attacker had scripted ten
identical checkout requests and sent them in parallel. Across a few hundred
cards the shop shipped goods it was never paid for, and the gift card
programme was paused while the code was fixed.

## Root cause
**Check-then-act race on a balance (limit overrun, CWE-362).** Redemption
was three separate steps:

```python
balance = read_balance(code)          # SELECT balance ...
if balance < amount: reject
write_balance(code, balance - amount) # UPDATE ... SET balance = :new
```

Ten requests arriving together all run the `SELECT` before any `UPDATE`
lands, so all ten see $50, all ten pass the check, and all ten write $0.
Each write is "correct" on its own, which is why the final balance looked
normal. The test `test_ten_parallel_requests_all_spend_the_same_fifty_dollars`
forces this timing with a barrier and shows ten successes worth 50000 cents
from a 5000-cent card.

## Solution
`redeem` in `solution.py` asks the store to do the check and the deduction
as **one atomic step** (`deduct_if_covered`). In SQL that is a single
conditional update whose affected-row count tells you whether it worked:

```sql
UPDATE gift_cards SET balance = balance - :amount
WHERE code = :code AND balance >= :amount;   -- 1 row = paid, 0 rows = reject
```

No other request can run between the check and the write, so of ten
parallel $50 requests exactly one succeeds and nine are rejected; three
parallel $15 requests out of ten fit in $50 and leave $5 (both tested).
Amounts must be positive whole cents, so a negative amount cannot top up a
card.

## Trade-offs
- `SELECT ... FOR UPDATE` inside a transaction also works, but holds a row
  lock across application code; the single conditional `UPDATE` is shorter
  and cannot be forgotten halfway.
- Serializable isolation would catch the race too, but turns it into
  retryable serialization failures the caller must handle.
- The redemption ledger row and the balance change should be written in the
  same transaction; here they are separate calls to keep the example small.
- Rate limiting per card or per account reduces how fast an attacker can
  try, but does not fix the race: two requests are enough to double-spend.
- Pair this with an idempotency key per checkout (see backend-api-solutions
  problem 001) so an honest client retry is not rejected as a second spend.

## Run
```bash
python -m unittest -v test_solution.py
```
