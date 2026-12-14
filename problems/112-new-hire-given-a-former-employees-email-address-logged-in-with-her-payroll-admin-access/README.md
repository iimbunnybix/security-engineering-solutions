# 112 · New hire given a former employee's email address logged in with her payroll admin access

## Problem
An HR and payroll web app serves a 3,000-person company and uses the
company's identity provider (OpenID Connect single sign-on) for login. When
someone leaves, IT disables them at the identity provider; the payroll app's
own roles are cleaned up "when someone gets to it".

Eight months after a payroll administrator left, IT gave her address
(`priya@...`) to a new hire with the same first name, following the
company's "first name if free" policy. On his first day the new hire opened
the payroll app and saw every employee's salary and bank details: he was
logged in to the former administrator's account, with her `payroll-admin`
role and her history.

## Root cause
The app linked each SSO login to a local account by the token's `email`
claim (`naive_sso_login`): whoever currently holds the address *is* the
account. Email addresses are not permanent identifiers. They get recycled,
renamed and moved between people, and the OpenID Connect spec says the
`sub` (subject) claim, together with the issuer `iss`, is the only claim a
client should use as a unique, never-reassigned identifier for the user.
Disabling the old person at the identity provider did not help, because the
new person authenticated as himself — with the same email.

## Solution
`sso_login` in `solution.py`:

1. **Link by `(issuer, subject)`.** A returning login is found by its stable
   subject id, and the stored email is refreshed from the token, so renames
   at the identity provider keep working. `sub` is only unique per issuer, so
   the issuer is part of the key.
2. **An email collision is a conflict, never a match.** If no account is
   linked to this subject but one already has the email, the login is
   refused with `EmailOwnedByAnotherIdentity` and an admin decides. For an old
   account that was never linked (created before SSO), it is flagged
   `needs_review` instead of being silently claimed.
3. **New people get new accounts** with only the default `employee` role.

The tests show the new hire receiving `payroll-admin` through
`naive_sso_login`, and the fixed code refusing him, keeping the former
admin's account tied to her subject, and giving him a fresh account once the
old account's email has been archived.

## Trade-offs
- Migration: existing accounts must be linked to their subject. The safe way
  is a one-off bulk link while emails are known to be correct, or linking at
  each person's next login *before* any address is reused.
- Refusing on collision creates support tickets; the alternative of
  auto-creating a second account with the same email breaks anything else
  keyed by email (notifications, invites), so most teams prefer the ticket.
- Offboarding should still remove roles in the app (or via SCIM
  deprovisioning) promptly; linking by subject stops inheritance, not
  stale access for the original person.
- Related but different: 056 (an attacker pre-registers an unverified
  account that SSO later merges into).

## Run
```bash
python -m unittest -v test_solution.py
```
