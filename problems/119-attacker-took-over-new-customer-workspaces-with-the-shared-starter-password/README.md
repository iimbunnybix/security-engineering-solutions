# 119 · Attacker took over new customer workspaces with the shared starter password

## Problem
A B2B project-management SaaS opens a workspace for every new customer after the contract is
signed. The sales tool created the customer's first admin account with the same starter
password for everyone and set a "must change password at first login" flag. The password was
in the onboarding PDF that sales sent to every prospect, and it ended up on a public file
sharing site.

New customers often took days to log in. A customer who finally did found that their
password had "already been changed", and support reset it for them. Weeks later the same
customer reported that a stranger had been an admin of their workspace all along, invited
from the admin account on day one, reading every project and exporting the client list.
The audit found dozens of workspaces where the first login came from IP addresses the customer did
not recognise.

The tests show both steps: anyone can log in to a fresh account with the starter password,
and the first person to use it picks the real password, after which the real admin's
"first login" fails.

## Root cause
A password that is the same for many accounts is not a secret; it is public as soon as one
person who knows it leaks it. The "change at first login" flag only decides **who** sets
the real password: whoever logs in first. Between account creation and the real admin's
first login, every new workspace was open to anyone who knew the shared password.

Generated "random" starter passwords sent by email have the same weakness to a smaller
degree if they never expire and can be used as a normal login.

## Solution
- The account is created with **no usable password** (`password_hash = None`), so no login
  can succeed until setup is done.
- A random setup token (32 bytes from `secrets`) is emailed to the admin's address as a link.
  The server stores only its SHA-256 hash, so a copy of the database does not contain usable
  links.
- `complete_setup` accepts the token **once**, only within 72 hours, and only for the account
  it was issued for. It marks the token used before setting the password, so a replay fails.
- A password that is too short is refused without using up the link.

## Trade-offs
- The setup link is only as safe as the admin's mailbox. For high-value accounts combine it
  with SSO (the customer's own identity provider) or require MFA enrolment during setup.
- Links expire. Admins who wait too long need a "send a new link" flow, which must invalidate
  older links and go only to the address on file.
- Pending accounts are still visible as users of the workspace. Show them as "invited" and
  alert if a link is not used within the lifetime.
- The real fix for the incident also needed clean-up: find accounts whose password was still
  the shared one (by checking each hash against it), disable them, and send setup links.
  The same check belongs in any audit of default credentials, for example on devices and
  internal tools.

## Run
```bash
python -m unittest -v test_solution.py
```
