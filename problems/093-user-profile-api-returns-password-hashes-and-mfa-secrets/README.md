# 093 · The team page's JSON included every teammate's password hash and MFA secret

## Problem
A B2B project tool has a team page that shows each member's name and avatar.
It calls `GET /api/team`, and clicking a member calls `GET /api/users/<id>`.
Both handlers returned `asdict(user)`: the whole user row.

The page rendered only two fields, so the UI looked fine. A customer's
security reviewer opened the browser's network tab and found, for every
member of a 400-person workspace, the `password_hash`, the TOTP
`mfa_secret`, any pending `reset_token`, `failed_login_count`, a
`is_fraud_flagged` flag and support's `internal_notes`. Any signed-in member
could take a teammate's MFA secret and pending reset token and take over the
account, and crack weak password hashes offline. The customer paused their
rollout and the incident became a disclosure to every workspace.

An earlier hot-fix had stripped `password_hash`, `mfa_secret` and
`reset_token` with a denylist. It still sent 10 of the 13 columns, 4 of them
sensitive: the internal flags, the notes, and `stripe_customer_id`, a column
added by a later migration that nobody added to the denylist.

## Root cause
**Excessive data exposure (OWASP API Security Top 10, API3: Broken Object
Property Level Authorization).** The API serialized the storage model
instead of a response model and relied on the client to show only what it
should. A denylist has the same flaw in a smaller form: it is safe only
until someone adds a column, and the default for a new column is "public".

## Solution
`solution.py` keeps `naive_serialize_user` and `denylist_serialize_user`
for comparison and adds:

1. **Allowlists per audience.** `PUBLIC_FIELDS` (3 fields: id, name,
   avatar) for teammates, `SELF_FIELDS` (adds email and role) for your own
   profile, `ADMIN_FIELDS` (adds `last_login_ip`) for workspace admins.
   `serialize_user` copies only the listed fields, so a new column is hidden
   until someone deliberately adds it to an allowlist.
2. **Audience chosen by the server.** `audience_for` compares the viewer to
   the subject and checks the viewer's role; a client cannot ask for the
   admin view with a query parameter.
3. **Same rules everywhere.** The team list serializes each member through
   the same function as the single-user endpoint, so the two can't drift.
4. **A guard against mistakes.** `check_allowlists` runs at import time and
   refuses any allowlist that names a field in `SENSITIVE_FIELDS` or a field
   that does not exist. The tests also call every endpoint as every kind of
   viewer and fail if a sensitive key, or any secret value, appears.

## Trade-offs
- Every new field needs an explicit decision and a one-line allowlist edit.
  That friction is the point, but expect "why is my field missing" questions.
- `SENSITIVE_FIELDS` is itself a list someone must maintain; it is a second
  safety net, not the main control. The allowlist is what protects new
  columns.
- Field-level rules here are per audience. If permissions get finer (e.g.
  HR can see phone numbers), use a policy function per field or a schema
  library's per-role views instead of more tuples.
- Secrets that never need to leave the auth service (password hash, MFA
  secret) are better kept in a separate table the API layer cannot load at
  all; then a serializer bug cannot leak them.
- This does not cover objects a viewer should not see at all (IDOR, see
  problem 006); it controls which properties of an allowed object are sent.

## Run
```bash
python -m unittest -v test_solution.py
```
