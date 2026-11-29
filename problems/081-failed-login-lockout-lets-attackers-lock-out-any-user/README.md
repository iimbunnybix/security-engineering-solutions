# 081 · Customers locked out of their accounts every hour: anyone could trigger the lockout with five wrong passwords

## Problem
A brokerage's web login locked an account for one hour after 5 failed
passwords. This was a security control, added after a credential-stuffing
scare. During a volatile trading day, support was flooded by customers who
could not log in to sell: "account locked", again and again, even right
after the hour ran out. Logs showed a script cycling through a list of
customer emails, sending 5 random passwords to each, every hour.
Nobody's password was guessed. The attacker simply kept many
people out of their accounts at the worst possible time.

## Root cause
The failure counter and the lock were keyed by **account only**. The lock
could not tell the attacker's failures from the owner's, so anyone who
knew a username (often a guessable email) controlled whether its owner could
log in. In the reproduction, 5 guesses lock the victim out. Repeating them
once an hour keeps the victim out for all 24 hours tested. Hard lockout
turns a brute-force defence into a denial-of-service tool.

## Solution
`LoginService` counts failures per **(account, client)**:
- A **client** is a device cookie issued after a correct password on that
  browser, or the source IP when no valid cookie is presented. Cookie values
  the service never issued fall back to the IP, so attackers can't mint
  fresh budgets.
- 5 failures block that client **for that account** for 15 minutes. The
  attacker's IP is blocked, but the victim on their own IP, or on a known
  device even behind the same IP, still logs in.
- Spraying from many IPs is handled account-wide without a lockout: 20
  failures within an hour make the account require a **CAPTCHA**, which
  slows bots while a real user can still get in.
- A successful login resets only that client's counter.

## Trade-offs
- IP keying is weak against botnets with many addresses. The CAPTCHA step
  is the backstop there. Add breached-password checks and MFA too, since
  throttling alone can't stop a correct stolen password.
- IPv6 users can rotate through a /64. Key IPv6 clients by prefix (see
  problem 047).
- Device cookies must be random, bound to the account and revocable. The
  counter in `_trust_device` is only for deterministic tests.
- Behind NAT (offices, mobile carriers) many people share one IP. The
  15-minute block is per account, so colleagues using other accounts are
  not affected.
- NIST SP 800-63B requires limiting failed attempts but suggests CAPTCHA,
  delays and risk-based checks so attackers can't use lockout against users.

## Run
```bash
python -m unittest -v test_solution.py
```
