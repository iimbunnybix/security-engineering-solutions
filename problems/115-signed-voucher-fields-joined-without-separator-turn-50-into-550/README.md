# 115 · Customers turned a ₹50 voucher into ₹550 by moving one digit in the link, and the signature was still valid

## Problem
An online shop emails voucher links such as
`/redeem?voucher=70015&amount=50&sig=...`. The signature is an HMAC with a secret key,
so that nobody can change the amount. Finance noticed that more credit had been
redeemed than issued. The signing key had not leaked, and every redeemed link had a
**correct** signature.

Customers had moved a digit from the voucher id to the amount:
`/redeem?voucher=7001&amount=550&sig=...`, with the signature unchanged. In the test,
one ₹50 voucher pays out **₹2,150**, because each new position of the boundary also
looks like a voucher that has not been used yet.

## Root cause
The signature covered `voucher_id + amount`, joined without a separator:

| Voucher | Amount | Signed text |
|---|---|---|
| `70015` | `50` | `7001550` |
| `7001` | `550` | `7001550` |

HMAC did its job: the same text gives the same signature. The text was **ambiguous**,
because it did not say where the id ended. The attacker needed no key and no
cryptography.

## Solution
- `safe_message` writes the **length in front of each field**: `5:70015` and `2:50`.
  The boundaries are now part of what is signed, so moving one changes the text and
  the signature no longer matches.
- The text starts with a purpose (`voucher-link-v2`). A signature made for another
  kind of link with the same key cannot be used here.
- `is_plain_number` allows only one spelling of each number, so `050` and `+50` are
  refused.

A test splits a string that imitates the length format at every position and checks
that all results differ.

## Trade-offs
- All links that were already sent have old signatures. Either send new ones, or
  accept the old format for a short time and look up the amount in the database.
- A separator such as `|` also works, but only if no field can ever contain it.
  Lengths need no such promise. Signing the JSON form of a list is another safe way.
- Everyone who creates or checks signatures must use exactly the same format. Share
  one function instead of writing it twice.
- The safest design does not put the amount in the link at all: send only a random
  voucher code and keep the amount in the database. Signatures are useful when the
  service that redeems the link cannot reach that database.
- `redeemed_ids` is a set in memory here. In production, use a unique key in the
  database so that two requests cannot redeem the same voucher.

## Run
```bash
python -m unittest -v test_solution.py
```
