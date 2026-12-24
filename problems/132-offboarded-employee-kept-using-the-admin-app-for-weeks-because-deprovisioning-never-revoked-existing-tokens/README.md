# 132 · Offboarded employee kept using the admin app for weeks because deprovisioning never revoked existing tokens

## Problem
A company's internal admin app (refunds, customer lookups, account changes) uses single
sign-on through its identity provider, which also deprovisions users over SCIM. A support
agent left the company; HR offboarded them the same day, the IdP showed the account as
disabled and the agent could no longer log in. Three weeks later an audit of refunds found
actions made by that account after the leaving date. The former employee had stayed signed
in on a personal laptop with "remember me", and a script on their machine used an API
token, both issued before offboarding with a 90-day lifetime.

## Root cause
The SCIM "disable user" handler only set `active = False` on the account. That flag was
read at **login**, so new logins failed and offboarding looked complete. Every later
request was authenticated by checking that the session or API token existed and had not
expired; the account itself was never consulted. A token issued before offboarding stayed
valid for its whole lifetime. In the tests, the leaver's token still authenticates
21 days after offboarding.

## Solution
- `deprovision` marks the account inactive **and revokes every token the user holds**
  (sessions on every device, API tokens), and returns how many it revoked so the audit
  log shows that access was actually cut.
- `authenticate` checks, on every request, that the token exists, has not expired, has
  not been revoked, **and that the account is active right now**. The account check is a
  safety net for a token that revocation missed (for example a login racing the SCIM
  call); unknown users are treated as inactive, so the check fails closed.
- Revoked tokens stay revoked: if the person is re-hired and reactivated, they must log in
  again instead of their old devices silently regaining access.
- Tokens are random (`secrets.token_urlsafe`), and other users are unaffected.

## Trade-offs
- Re-checking the account on every request costs a lookup; cache it for a short time (a
  minute or so) and invalidate the cache from the SCIM handler, so the access window after
  offboarding is bounded and small.
- Stateless JWT access tokens cannot be revoked one by one; keep them short-lived
  (minutes) and make refresh go through a check like this one, or keep a revocation list.
- SCIM delivery can fail or be delayed. Alert on failed deprovisioning calls, and run a
  periodic reconciliation that compares the app's active users with the IdP's.
- Sessions in other systems the user reached through SSO (SaaS tools, VPN) need the same
  treatment; the IdP's "sign out everywhere" only covers apps that honour it.

## Run
```bash
python -m unittest -v test_solution.py
```
