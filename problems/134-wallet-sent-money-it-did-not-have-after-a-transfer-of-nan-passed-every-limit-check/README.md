# 134 · Wallet sent money it did not have after a transfer of NaN passed every limit check

## Problem
A peer-to-peer payments app lets users send up to 1,000 per transfer from their wallet
balance. The finance team's daily reconciliation showed a few wallets whose balance was
not a number at all, and cash-out accounts that had received tens of thousands more than
any sender had. An attacker had sent `"NaN"` as the amount of a transfer between two of
their own wallets, then sent the 1,000 maximum to a cash-out account again and again
from a wallet holding 5. In the tests, ten such transfers move **10,000** out of a wallet
that held 5.

## Root cause
- The handler parsed the amount with `float(raw_amount)`. `float()` accepts `"nan"`,
  `"NaN"`, `"inf"` and similar strings without complaint.
- Every check was written as "reject if bad": `amount <= 0`, `amount > limit`,
  `amount > balance`. In IEEE 754 **every ordered comparison with NaN is False**, so NaN
  was never rejected, and the transfer ran.
- `balance - NaN` is NaN, so the sender's balance became NaN. From then on
  `amount > balance` was False for every amount, and the insufficient-funds check was
  disabled for that wallet for good.

## Solution
- **Parse money as `Decimal` and demand a finite value** (`parse_amount`): NaN, sNaN
  and Infinity are rejected, as are exponent forms like `5e-1` and amounts with more than
  two decimal places, which would otherwise be rounded silently.
- **Check ranges positively** (`is_within`): the transfer runs only if
  `0.01 <= amount <= limit` and `0.01 <= amount <= balance` are True. A value that
  somehow slips through and compares as False is then refused instead of allowed:
  the checks fail closed.
- Balances are `Decimal` too, so money is exact and a bad value cannot spread through
  float arithmetic. Python's `Decimal` also raises `InvalidOperation` on an ordered
  comparison involving NaN instead of returning False. (The original code would have
  crashed, not passed, had its limit been a `Decimal`.)

## Trade-offs
- Stricter parsing rejects inputs some clients may send today (`"1e2"`, `"10.999"`);
  return a clear 400 message and check client logs before turning it on.
- JSON numbers parsed by a standard JSON library are floats unless told otherwise
  (`json.loads(..., parse_float=Decimal)`); amounts sent as strings avoid the issue
  entirely. Python's `json` also accepts the non-standard `NaN` literal by default.
- Wallets already poisoned need a repair: recompute their balance from the ledger of
  transfers and freeze cash-outs until reconciled.

## Run
```bash
python -m unittest -v test_solution.py
```
