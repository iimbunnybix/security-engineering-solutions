# 128 · Stolen 15-minute access tokens worked for months because the new login service wrote exp in milliseconds

## Problem
An online brokerage issues 15-minute JWT access tokens; a refresh token, which can be revoked,
gets new ones. The short lifetime is the main protection against stolen access tokens: a token
copied from a laptop or a log file should be useless a quarter of an hour later.

The login service was rewritten in a new language. Months later, an investigation into a
compromised account found API calls made with an access token issued 87 days earlier, from a
laptop the customer had reported stolen. Revoking the refresh token had not helped. Every
access token issued since the rewrite was affected.

## Root cause
JWT `exp` and `iat` are **seconds** since 1970 (RFC 7519 "NumericDate"). The new service
filled them from a **millisecond** clock (`Date.now()` in JavaScript, `System.currentTimeMillis()`
in Java). The API compared `exp` with the current time in seconds:

- for a login at 1,800,000,000 s, the token said `exp = 1,800,000,900,000`;
- read as seconds, that is the year 59009, so `exp > now` was always true.

The verifier checked only "is `exp` in the future?". Nothing asked whether the claims made
sense, so the mistake passed every test that used freshly issued tokens.

## Solution
- **The issuer writes whole seconds** (`issue`), as the standard requires.
- **The verifier checks that the time claims are plausible**, not only expiry
  (`check_time_claims`):
  - `iat` and `exp` must be numbers (strings and booleans are refused; in Python `True` is an
    `int`);
  - `iat` must not be more than `CLOCK_LEEWAY_SECONDS` (60 s) in the future; a millisecond `iat`
    is tens of thousands of years ahead;
  - `exp - iat` must not exceed `MAX_TOKEN_LIFETIME_SECONDS` (1 hour); a millisecond `exp`
    with a seconds `iat` fails here;
  - then the normal expiry check, with the same 60 s leeway.

## Trade-offs
- The maximum lifetime must cover every token type this verifier accepts. Services that also
  accept long-lived tokens need a separate limit per token type (or per audience).
- Requiring `iat` breaks issuers that leave it out; they should be fixed, but you may need a
  transition period with a hard upper bound on `exp - now` instead.
- JWT libraries check that `exp` is a number and accept a leeway, but a maximum token age is
  often optional or missing (PyJWT has none), so add the lifetime check yourself.
- A contract test between issuer and verifier (decode a real token and assert
  `exp - iat == 900`) would have caught the rewrite before release.

## Run
```bash
python -m unittest -v test_solution.py
```
