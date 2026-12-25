# 133 · Attacker reset the password after the victim moved the account to a new email because old reset links stayed valid

## Problem
A marketplace sends password-reset links that are valid for 24 hours. A seller's old
personal mailbox was compromised in an unrelated breach. The attacker requested a reset
link for her marketplace account, which arrived in that mailbox. The seller got a "reset
requested" notice on her phone, logged in and changed her account email to a new,
secure address, believing the old mailbox was now out of the picture. Hours later the
attacker opened the link, set a new password and emptied her pending payouts. Support
found several similar cases after a credential-dump wave.

## Root cause
Reset links were **stateless signed tokens over `(user id, expiry)` only**. The server
checked the signature and the expiry, so a link stayed valid for its whole lifetime no
matter what happened to the account. Changing the email did not invalidate links already
mailed to the old address, and nothing tied a link to the address it was sent to. The
same gap let a link be used more than once until it expired.

## Solution
- **Sign the account state into the link** (`make_link_token`): the signature covers the
  user id, the expiry and a fingerprint of the current email (lower-cased) and password
  hash. The fingerprint is not in the link; `verify` recomputes it from the account as it
  is now.
- **Changing the email kills every earlier link**: the fingerprint changes, so the
  signature no longer matches. Links requested after the change work normally.
- **Single use for free**: the reset itself changes the password hash, so the same link
  fails the second time.
- Malformed links, unknown users, edited user ids and expired links are all rejected with
  the same `InvalidResetLink`, so the response does not reveal which check failed.

## Trade-offs
- Any password or email change invalidates all outstanding links, including a legitimate
  one the user requested just before; they simply request another.
- A stateful alternative (store a random token per request in the database, delete all
  of a user's tokens on email or password change) allows listing and revoking links, at
  the cost of a table and a lookup.
- Also send a notice to the old address when the email changes, and shorten the link
  lifetime (e.g. 1 hour) to shrink the window further.
- The signing key here is generated at start-up for the demo; in production it must come
  from a secret store and be shared by all servers, or links break across instances.

## Run
```bash
python -m unittest -v test_solution.py
```
