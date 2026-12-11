# 105 · Login limit of 5 tries let an attacker make thousands of guesses by changing letter case

## Problem
A B2B SaaS app locks password guessing after 5 failed logins per email
address for 15 minutes. A penetration test reported that the limit could be
skipped entirely: after 5 failures for `alice@example.com`, the tester simply
sent `Alice@example.com`, then `aLice@example.com`, and so on, and every
spelling got 5 fresh guesses against the same account. Logs later showed a
real attacker had used the same trick against admin accounts, rotating case
on every lockout.

`alice@example.com` has 15 letters, so there are 2^15 = 32,768 case variants,
each with 5 guesses: about 160,000 guesses per 15-minute window instead of 5.
In the tests, an attacker rotating through 200 variants has **all 1,000**
guesses checked by the original code and **5** by the fix.

## Root cause
Two parts of the same login flow disagreed on what "the same user" means.
The account lookup normalised the input (trim spaces, ignore case), so every
variant reached Alice's account. The throttle counted failures under the
input string exactly as typed, so every variant had its own empty counter.
Any normalisation the lookup does and the throttle does not (case, spaces,
Unicode forms, `+tags`, phone formats) becomes a bypass.

## Solution
`solution.py`:
1. `canonical_login_name` is the **single** definition of the login name
   (`strip()` + `casefold()`), used by both the lookup and the throttle.
2. `LoginService.throttle_key` keys the counter by the **account id** when
   the account exists. Whatever spelling, or a future login path such as
   phone number, resolves to the account, it hits the same counter.
3. Unknown accounts are throttled under the canonical name with a separate
   prefix, so variants of a non-existent name do not get extra guesses either
   (and the response looks the same as for real accounts).

## Trade-offs
- A per-account lock lets anyone lock a victim out by failing 5 times
  (a denial of service). Pair it with per-IP / per-network limits and
  progressive delays rather than hard locks; see problems 018 and 047.
- `casefold()` is right for the local part only if your system treats email
  as case-insensitive (most do, although RFC 5321 allows case-sensitive local
  parts). Choose one rule and apply it at signup too.
- Looking up the account before throttling costs one database read per
  attempt; that is cheap compared with the password hash.

## Run
```bash
python -m unittest -v test_solution.py
```
