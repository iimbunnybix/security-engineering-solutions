# 140 · Stolen session token kept working for a day after the user logged out, because logout only deleted the browser cookie

## Problem
A tax-filing web app uses signed, stateless session tokens (valid for 24 hours) so that
any API server can check a request without a database lookup. A user filed her return on
a library computer, clicked "Log out" and left. The next visitor restored the previous
browser session from history, the old cookie came back, and he could read her return,
including bank details, for the rest of the day. Security later found the same pattern
abused with tokens stolen by browser malware: victims logging out did nothing.

## Root cause
Logout was purely client-side: the server answered with "delete this cookie" and
remembered nothing. Token verification checked only the HMAC signature and the expiry
time, both of which are still valid on a copied token. A signed token proves *who it was
issued to and when*; it cannot know that the user later logged out unless the server
keeps some state. In the test, the token still verifies an hour after the "logout".

## Solution
`SessionGuard` adds a small amount of server-side state on top of the signature check:
- **Per-token revocation.** Every token has a random ID (`jti`). `logout()` stores that
  ID until the token's own expiry time; `verify()` rejects stored IDs. Other devices of
  the same user stay signed in.
- **Log out everywhere.** `logout_everywhere()` records "tokens issued before now are
  invalid" for the user, so one write kills every old token (use it after a password
  change or a suspected compromise). A token issued afterwards works normally.
- **Bounded size.** An entry is useless once its token has expired, so `prune()` drops
  it; the list never holds more than one day of logouts.
- Signature and expiry are still checked first, with a constant-time comparison.

## Trade-offs
- This reintroduces a lookup per request. The list is small and can live in a shared
  cache (Redis, memcached) with a TTL equal to the token's remaining lifetime; if every
  request already hits the database, ordinary server-side sessions are simpler.
- If the revocation store is unreachable, you must choose between failing closed (outage)
  and failing open (revoked tokens work briefly). For a tax app, fail closed.
- Short-lived access tokens (5-15 minutes) with a revocable refresh token reduce how
  long a stolen token is useful, but do not make logout immediate on their own.
- Revocation does not help if the token is stolen again; mark cookies `HttpOnly`,
  `Secure` and `SameSite`, and offer a "signed-in devices" page.

## Run
```bash
python -m unittest -v test_solution.py
```
