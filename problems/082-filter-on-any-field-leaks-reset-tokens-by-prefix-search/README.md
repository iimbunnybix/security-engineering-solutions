# 082 · Team lead's account taken over: the directory API's ?filter= let an attacker guess her reset token character by character

## Problem
A SaaS company's internal team-directory API supports generic filters
(`GET /users?team=platform&name__startswith=As`), built on an ORM's dynamic
`filter(**params)`. Responses go through a serialiser that returns only
`user_id, name, team, email`. A contractor triggered a password reset for a
team lead, then took over her account a few minutes later without ever
seeing her email. The audit trail showed a few hundred directory requests
like `?email=lead@…&reset_token__startswith=3f9`.

## Root cause
Hiding a field in the **output** doesn't stop it being used in the
**query**. The endpoint passed every query parameter to the filter, so
`reset_token__startswith=<guess>` worked, and "one result vs. empty list"
answered yes or no for each guessed prefix. With a 16-character hex
alphabet, at most 16 guesses recover each character. In the reproduction
the 32-character token is fully recovered in **263** requests
(the worst case is 512). `password_hash` could be probed the same way.

## Solution
`list_users` validates every filter against an explicit **allowlist**
before running the query:
- `FILTERABLE_FIELDS` names each field that can be filtered, and the
  operators allowed on it. For example, `email` only supports `exact`, so
  prefix-probing emails is impossible too.
- Anything else raises `FilterRejected` (HTTP 400). The error is the same
  for a hidden field and for a field that doesn't exist, so the error
  doesn't reveal which secret columns exist.
- New model columns are not filterable by default.

## Trade-offs
- The allowlist has to be kept up to date as product features need new
  filters. That friction is intended.
- Reset tokens should also be stored **hashed**. Then even a prefix oracle
  recovers only the hash, which the attacker can't use. Short expiry and
  single use (see problem 078) limit the window further.
- Other oracles remain possible: sorting (`?order_by=reset_token`), counts
  and timing. Allowlist `order_by` the same way and rate-limit list
  endpoints.
- GraphQL and OData filters have the same failure mode. Apply the allowlist
  in the resolver layer, not in the serializer.

## Run
```bash
python -m unittest -v test_solution.py
```
