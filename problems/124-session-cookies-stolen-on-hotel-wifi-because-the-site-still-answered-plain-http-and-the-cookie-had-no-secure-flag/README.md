# 124 · Session cookies stolen on hotel wifi because the site still answered plain http and the cookie had no Secure flag

## Problem
An online shop served every page over https, so the team assumed sessions were safe. Support
then saw a cluster of account takeovers: orders shipped to new addresses and stored cards used,
all from customers who had recently stayed at the same conference hotel. The attacker never
needed a password. The hotel network (and its captive portal) carried plain http traffic, and
whenever a customer's browser loaded `http://shop.example/` (a typed address without
`https://`, an old bookmark, or an http link the portal injected), it sent the session cookie
in clear text. Anyone watching the network copied the cookie and was logged in as that customer.

In the tests the customer logs in over https; one http visit a day later puts the live session
token on the wire, where the fake eavesdropper reads it.

## Root cause
Three gaps lined up:
- The session cookie had no **Secure** attribute, so browsers attach it to http requests to the
  same host, not just https ones.
- The server still **answered on http** with a normal page instead of only redirecting.
- No **Strict-Transport-Security** (HSTS) header was sent, so the browser had no reason to
  upgrade `http://` to `https://` on its own before sending the request.

A redirect alone does not help: the browser sends the cookie with the http request that
receives the redirect.

## Solution
- **Hardened cookie**: `__Host-session` with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`
  and no `Domain`. Secure keeps it off http entirely; HttpOnly keeps scripts from reading it;
  the `__Host-` prefix makes browsers reject the cookie unless it is Secure, host-only and
  Path=/, so a sibling subdomain or an http response cannot plant or overwrite it.
  `validate_host_prefixed` checks the same rules on the server so a misconfiguration fails
  loudly instead of the browser silently dropping the cookie.
- **http only redirects**: `secure_handle` answers every http request with `301` to https and
  never sets a cookie or renders content there.
- **HSTS** on every https response with `max-age=31536000` (one year). Once the browser has
  seen it, later `http://` visits are upgraded to https inside the browser, so nothing is
  sent in clear at all. HSTS is not sent over http because browsers ignore it there (RFC 6797).

The tests use a small fake browser that applies those browser rules (Secure cookies only on
https, `__Host-` validation, HSTS only from https and only until `max-age` runs out) and logs
what each request put on the network.

## Trade-offs
- HSTS only works after the first successful https visit, and a user's very first http
  request is still exposed. Submitting the domain to the HSTS preload list (needs
  `includeSubDomains; preload` and every subdomain on https) closes that gap, but is slow and
  hard to undo, so roll out with a short max-age first.
- The Secure flag keeps the cookie off http even when HSTS is missing or expired; the tests
  check this on its own, which is why both defences are used.
- `SameSite=Lax` still sends the cookie on top-level navigations from other sites (needed for
  links from emails); `Strict` is safer against CSRF but logs users out on those links.
- The `__Host-` rename logs everyone out once when it ships, and it prevents sharing the
  session across subdomains (by design).
- None of this protects a session already stolen; rotate or revoke sessions for the affected
  customers, and bind high-risk actions (new address, saved cards) to re-authentication.

## Run
```bash
python -m unittest -v test_solution.py
```
