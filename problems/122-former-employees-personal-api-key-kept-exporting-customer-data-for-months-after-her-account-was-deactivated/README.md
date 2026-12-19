# 122 · Former employee's personal API key kept exporting customer data for months after her account was deactivated

## Problem
A B2B analytics company lets staff create personal API keys for scripts and notebooks. When a
data analyst left, IT followed the offboarding checklist: account deactivated, sessions ended,
SSO access removed. Four months later a customer audit of export logs showed nightly exports
of the full customer table under her name, continuing long after her last day. A cron job on
a forgotten laptop was still calling the API with her key. The company had to notify
customers about the exposure.

In the tests, after the original offboarding step the analyst's key still authenticates, and
it also keeps working if her user record is moved to another organisation.

## Root cause
The key and the person were checked by two different systems. Offboarding changed the
**user** (`active = False`) and killed **sessions**, but API authentication only asked "does a
key with this hash exist, and was it revoked?". It never looked at the key's owner. Personal
keys were not on the offboarding checklist, so nothing revoked them, and a key with no expiry
stays valid forever.

## Solution
Fix both sides, so missing one of them is not enough to leave a hole:

- **Check the owner on every request.** `authenticate` loads the key's owner and rejects the
  key if the owner is missing, inactive, or no longer in the organisation the key was created
  for. A key is never more valid than its owner is right now, even if a revocation step is
  forgotten.
- **Revoke keys during offboarding.** `deactivate_user` disables the account and revokes
  every key the user owns, and returns the count for the offboarding log. Reactivating the
  account later does not bring old keys back; the user creates new ones.
- Keys are random (`secrets.token_urlsafe`) and only their SHA-256 hash is stored, so the
  key table does not hold usable keys.

## Trade-offs
- The owner check adds a user lookup to every API request; cache it for a few seconds if
  needed, and accept that deactivation then takes effect within that window.
- Automations that must survive staff changes should use service accounts owned by a team,
  not personal keys. Otherwise the fix breaks a real integration when its creator leaves, so
  warn owners and admins before deactivating someone with active keys.
- Key expiry (for example 90 days) and alerts on keys unused for weeks limit damage from
  keys that are forgotten while their owner is still employed.
- SCIM provisioning from the identity provider makes deactivation automatic, but only for
  the account; key revocation still has to be tied to it, as here.

## Run
```bash
python -m unittest -v test_solution.py
```
