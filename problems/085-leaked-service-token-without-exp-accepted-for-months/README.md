# 085 · A service token leaked in an incident still worked six months later, after "all tokens had expired"

## Problem
Internal services call each other with HS256 JWTs. After a CI log leaked a
token for the `billing-worker` service, the team rotated nothing: tokens
"expire after 15 minutes", so the leak was closed as harmless. Six months
later the same token showed up in requests from an unknown host, still
reading invoices. It had been accepted the whole time. A search of the
access logs found dozens of other long-lived tokens in use, all minted by an
old internal script that a few batch jobs still called.

## Root cause
`naive_verify` checked the signature correctly and then only did:

```python
if "exp" in claims and claims["exp"] < now:
    reject()
```

- The old script never set `exp`, so the check was skipped and the token was
  valid **forever**. The 15-minute expiry was a habit of the main token
  service, not a rule the verifier enforced.
- `iat` and `nbf` were never read, so a token "issued" six months in the
  future (a broken clock or a hand-made token) was accepted at once.
- `json.loads` accepts `NaN`, and `NaN < now` is `False`, so `"exp": NaN`
  also never expires. A string or `true` either crashes the verifier or
  compares in odd ways.

## Solution
`verify_token` keeps the same signature check and then calls
`check_time_claims`:
- `exp` and `iat` are **required**. Each must be an `int` or `float`, not a
  `bool` (in Python `True` is an `int`), and floats must be finite.
- `check_lifetime` requires `0 < exp - iat <= MAX_TOKEN_LIFETIME_SECONDS`
  (1 hour). Even a token that was minted wrongly cannot outlive this.
- `exp` is enforced with a `CLOCK_SKEW_LEEWAY_SECONDS` (30 s) leeway, and
  `iat` / `nbf` more than 30 s in the future are rejected.
- The time comes from an injected `Clock`, so tests use a `FakeClock` and
  move it six months forward without sleeping.

## Trade-offs
- Requiring `iat` breaks issuers that only set `exp`. The alternative is to
  bound `exp - now` instead, which catches the same leaks but cannot tell a
  token's real age. Fix the issuers; do not relax the verifier.
- A short lifetime limits how long a leaked token works but does not end it
  at once. Revocation (a deny list of `jti` values, or rotating the signing
  key) is still needed for incidents; rotating the key would have closed
  this one.
- The leeway is a trade between rejecting tokens from servers with drifting
  clocks and letting expired tokens work a little longer. Keep clocks in
  sync with NTP and keep the leeway small.
- Libraries such as PyJWT check `exp`/`nbf`/`iat` when present but accept a
  token without them unless told otherwise (`options={"require": ["exp",
  "iat"]}`). The same mistake is easy to make there.

## Run
```bash
python -m unittest -v test_solution.py
```
