# 110 · Attackers with stolen passwords skipped MFA by opening the account page directly after the password step

## Problem
A brokerage's web app requires a one-time code for every login. The flow is
two pages: the user submits email and password, the server replies "OK, go
to `/mfa`", and the browser shows the code prompt. Customers and auditors saw
the MFA screen every time and believed accounts were protected even when
passwords leaked.

After a phishing campaign harvested customer passwords, several accounts had
payout bank details changed although the attackers never had the phones that
receive the codes. The access logs showed the pattern: `POST /login` (200),
then straight to `GET /api/account` and `PUT /api/payout-details`, with no
request to `/mfa` at all.

In the simulation, after only the password step the original app returns the
account (`200`, `account: alice`).

## Root cause
**The server considered the user logged in after the password step; MFA was
enforced only by the browser following a redirect.** `submit_password` put
`user_id` into the session, and every protected endpoint checked only for
`user_id`. The MFA page was a suggestion in the response, not a state the
server tracked, so any client that ignored it (a script, curl, or a browser
with the URL typed in) had a fully authenticated session. A security control
that lives in the client's navigation is not a control.

## Solution
`TwoStepAuth` makes the login state explicit on the server:

1. **Password step** clears the session and stores only
   `mfa_pending_user` and the time. No protected endpoint accepts this
   state; they still require `user_id`.
2. **MFA step** reads the user from the pending state (never from the
   request, so the attacker's own code cannot complete someone else's
   login), checks the code in constant time, and only then issues a **new
   session** containing `user_id`. The old session is emptied, so a session
   ID observed before MFA (session fixation, problem 020) is worthless.
3. **The pending state expires** after 5 minutes, so a half-finished login
   cannot be completed much later.

With the fix, the account API answers `401` after the password step and
`200` only with the session issued after a correct code.

## Trade-offs
- Every protected route must use the same "fully authenticated" check; a
  central middleware with deny-by-default (problem 073) avoids one route
  quietly accepting the pending state.
- The code check needs its own attempt limit (problem 028), otherwise
  the pending state becomes a brute-force window.
- Step-up for sensitive actions (changing payout details) should require a
  recent second factor even inside a full session (problem 042).

## Run
```bash
python -m unittest -v test_solution.py
```
