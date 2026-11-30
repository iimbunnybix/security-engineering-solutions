# 084 · Bots moved money through the wallet for free by sending thousands of 0.50 transfers

## Problem
A payments wallet charges 1% on peer-to-peer transfers. Finance noticed that
fee revenue per transferred unit had dropped, while the transfer count had
tripled. A handful of accounts, linked to a money-moving service, were
sending tens of thousands of transfers of exactly **0.50** each and paying
**no fee**. The ledger load from those transfers also slowed settlement for
everyone else.

## Root cause
`naive_fee` computed `amount * 1%` and rounded to the nearest cent with
round-half-even (banker's rounding):
- `0.50 × 1% = 0.0050`, which rounds to **0.00**; `0.49` gives `0.0049`, also
  **0.00**; `0.51` is the first amount with a fee (0.01);
- so sending 1,000.00 as one transfer costs **10.00**, but as 2,000 transfers
  of 0.50 it costs **0.00**.

Each rounding step was "fair" on its own. An attacker who controls the
transaction size can choose amounts where rounding always goes their way,
and repeat them as often as they like (a "salami" attack).

## Solution
- `transfer_fee` rounds the percentage fee **up** (`ROUND_CEILING`) to the
  next cent and applies a `MINIMUM_FEE` of 0.10. A fraction of a cent is
  always charged, so splitting can never make the total fee smaller. For
  1,000.00 split into 2, 7, 100 or 2,000 pieces the fee is 10.00, 10.01,
  10.00 and 200.00.
- `validate_amount` rejects zero, negative, NaN/infinite and **sub-cent**
  amounts (`0.005`), which would open another rounding gap between the fee
  and the ledger.
- `TransferService` caps transfers per account per day
  (`MAX_TRANSFERS_PER_DAY = 50`). Rejected transfers do not count towards
  the limit.

## Trade-offs
- A minimum fee makes small genuine transfers (splitting a coffee bill)
  relatively expensive. Some products instead offer a free allowance per
  month and charge the minimum after that.
- Rounding up is in the platform's favour and must be stated in the terms.
  Some regulations prescribe the rounding rule; check before changing it.
- A daily count limit is blunt. Abuse detection on patterns (many equal
  amounts, a fan-out to new accounts) catches more and blocks fewer real
  users, but needs more work.
- The same check applies to anything computed per transaction and paid
  out: cashback, interest, FX spreads. Round payouts down and charges up.

## Run
```bash
python -m unittest -v test_solution.py
```
