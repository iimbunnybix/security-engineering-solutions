# 146 · An attacker received a victim's password reset link by sending the email field as a list with his own address second

## Problem
An online shop's "forgot password" form posts `{"email": "<address>"}` to
`/password-reset`. A security researcher replayed the request with
`{"email": ["victim@shop.example", "attacker@evil.example"]}` and received,
in his own inbox, a working reset link for the victim's account: a full
account takeover with no interaction from the victim, who only got an
unexplained reset email of her own. GitLab shipped this class of bug in
2023 (CVE-2023-7028, rated critical).

In the tests the attacker's mailbox receives **1** token, and that token
resets **the victim's** account.

## Root cause
Two decisions combined:
1. The handler accepted `email` as a string **or a list** (added for a
   planned team feature), looked the account up by the **first** address,
   and mailed the link to **every** address in the request.
2. Even for a single string it mailed the address **as typed** by the
   caller, not the address stored on the account. That is harmless while the
   lookup is exact, but it means "who gets the link" was decided by the
   request rather than by the account.

JSON frameworks happily parse a list where the front end always sends a
string, so the type confusion is invisible until someone tries it.

## Solution
- `read_single_email` accepts only a non-empty **string**; lists, objects
  (`{"$ne": ""}`), numbers and `null` get `BadRequest` and no email is sent.
- `request_reset` looks the account up by normalised address and sends the
  link to `account.email`, **the address on record**, which is the only one
  proven to belong to the owner. Nothing is ever mailed to an address taken
  from the request.
- The response is the same whether or not the account exists, and only a
  SHA-256 hash of the token is stored.

## Trade-offs
- Schema validation at the edge (a JSON Schema or a typed request model)
  catches this whole class of bug for every endpoint, but needs every route
  to declare its body; the per-field check here is the minimum.
- Users who mistyped their address on record cannot recover by typing a
  different one; that has to go through support with identity checks,
  which is the point.
- If accounts can have several verified addresses, send to the verified
  ones on record (or let the user pick from masked options), never to new
  input.

## Run
```bash
python -m unittest -v test_solution.py
```
