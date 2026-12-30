# 144 · An attacker with a stolen password skipped MFA by sending the "remember this device" cookie from his own account

## Problem
A B2B invoicing app requires a TOTP code at login, with a "remember this
device" checkbox so accountants are not asked for a code on their own
laptop every day. After an MFA login with the box ticked, the server sets a
long-lived `trusted_device` cookie holding a random token.

Several customers' accounts were taken over by attackers who had their
passwords from an old breach. MFA was enabled on every one of those
accounts and the audit log showed no MFA prompt failing: each attacker
login went straight through. The common factor was the `trusted_device`
cookie in the attacker's requests, a valid token that had been issued to a
different, attacker-owned trial account.

## Root cause
The server kept trusted-device tokens in **one global set** and skipped MFA
whenever the cookie's token was in it. It checked that the token was real,
but not **whose** it was. Anyone could get a valid token by signing up,
enabling MFA on their own account and ticking the box; that token then
worked for every account whose password they knew. The tokens also never
expired and survived password resets, so even victims who reset their
password stayed exposed to a device the attacker had remembered.

## Solution
`TrustedDeviceLogin` replaces the set with records keyed by the token's
SHA-256 hash: `(email, issued_at, expires_at)`. A device token skips MFA
only if:
1. it was issued to **the account logging in**;
2. it has not expired (30 days after issue);
3. it was issued **after the account's last credential change**, so a
   password reset (or MFA reset) revokes every remembered device at once.

The password is always checked first; a device token only ever replaces
the second factor. Only hashes of tokens are stored, so a database leak
does not hand out working cookies. The tests show the attacker's own token
being refused for the victim, the victim's own device still trusted,
expiry, revocation by a password reset, and made-up tokens ignored.

## Trade-offs
- A remembered device is still a bearer token: malware that steals the
  victim's own cookie and password gets in. Binding the token to the
  device (a non-exportable key with WebAuthn or device-bound session
  credentials where supported) is stronger than a cookie.
- Users should be able to see and revoke remembered devices; the records
  here (account, issue time) are what such a page would list.
- Revoking on every password change means a routine password change also
  asks for MFA again on every device, which users notice but rarely mind.
- Thirty days is a policy choice; regulated environments often require a
  shorter window or no remembering at all for admin roles.

## Run
```bash
python -m unittest -v test_solution.py
```
