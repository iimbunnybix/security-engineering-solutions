# 141 · Botnet password spraying took over accounts without tripping the per-account or per-IP login limits

## Problem
A consumer app's login endpoint already had the standard defences: an account
was blocked after 5 failed logins in an hour, and a client IP after 10. One
weekend, support received a wave of "I didn't buy this" tickets. The login logs
showed millions of failures, but every account had at most three failures and
every IP at most two: a botnet was **spraying** a handful of common passwords
("Winter2026!", "Password1", "Welcome123") once each across the whole user
base, rotating IPs constantly. No counter ever reached its limit, and every
account whose owner used one of those passwords was taken over.

The test models it: 2,000 accounts, of which 39 (seeded, about 2%) use one of
three sprayed passwords. The botnet tries each password once against every
account, a new IP every two attempts: 6,000 attempts, **0 blocked**, and **all
39 weak accounts taken over**.

## Root cause
Both counters are keyed by something the attacker controls the spread of. A
spray keeps attempts per account below 5 (it only has three passwords) and
attempts per IP below 10 (it has thousands of IPs). The one thing every
malicious attempt shares, the password being tried, was never counted.

## Solution
`PasswordSprayGuard` in `solution.py` adds a third counter keyed by a
**fingerprint of the attempted password**:

- The fingerprint is an HMAC-SHA256 of the password with a server-side secret.
  The password is never stored, and without the secret a leaked counter table
  cannot be checked against a list of common passwords offline.
- On every failed login the guard records which **distinct accounts** that
  fingerprint failed on in the last hour. Repeated typos on one account count
  once; different typos by different users have different fingerprints.
- When one fingerprint has failed on 20 accounts, `protected_login` answers
  `step_up_required` (CAPTCHA, MFA or an email link) for **any** login with that
  password, right or wrong, so the attacker learns nothing about which
  accounts it would open. One alert per sprayed password is raised, showing
  only an 8-character fingerprint prefix.
- The per-account and per-IP limits stay in place for targeted guessing.

In the seeded run, each password fails on 20 accounts before it is flagged
(60 failures in total), the other 5,940 attempts get `step_up_required`, three
alerts fire and **0 accounts are taken over**. A weak account that happens to
be among the first 20 tried for its password could still be opened, so the
threshold should be low compared with the user base.

## Trade-offs
- Real users whose password is on the spray list also have to pass step-up
  while the spray lasts. That is the right outcome (their password is being
  attacked), and a good moment to ask them to change it.
- An attacker can spread attempts below 20 accounts per password per hour.
  That slows a spray across millions of users to a crawl; pair the guard with
  breached-password checks at signup and password change (problem 064) so
  common passwords are rare in the first place.
- The counter holds one entry per failed (password, account) pair for an hour,
  so memory grows with attack volume. Cap it, or keep it in a shared store
  with a TTL so every login server sees the same counts.
- MFA or passkeys remove the value of a sprayed password entirely; this guard
  protects users who have not enabled them.

## Run
```bash
python -m unittest -v test_solution.py
```
